package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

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

// detectDPKGEcosystem inspects an os-release file and returns "Ubuntu" or "Debian"
// when identified, or "" when missing/unknown.
func detectDPKGEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return ""
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "ID=") {
			continue
		}
		id := strings.TrimSpace(strings.TrimPrefix(line, "ID="))
		id = strings.Trim(id, `"'`)
		switch strings.ToLower(id) {
		case "ubuntu":
			return "Ubuntu"
		case "debian":
			return "Debian"
		}
	}
	return ""
}

func isUbuntuLTS(versionID string) bool {
	parts := strings.Split(versionID, ".")
	if len(parts) < 2 {
		return false
	}
	year, err := strconv.Atoi(parts[0])
	if err != nil || year < 6 {
		return false
	}
	if year == 6 && parts[1] == "06" {
		return true
	}
	return year%2 == 0 && parts[1] == "04"
}

// detectDPKGRelease inspects an os-release file and returns the OSV.dev versioned
// ecosystem string (e.g. "Ubuntu:20.04:LTS", "Ubuntu:23.10", "Debian:12") along with
// the raw VERSION_ID. When VERSION_ID is absent, it falls back to "Ubuntu" / "Debian".
func detectDPKGRelease(osReleasePath string) (ecosystem, versionID string) {
	if osReleasePath == "" {
		return "", ""
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "", ""
	}
	var id, verID, verText, prettyName string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			verID = v
		case "VERSION":
			verText = v
		case "PRETTY_NAME":
			prettyName = v
		}
	}

	switch id {
	case "ubuntu":
		if verID == "" {
			return "Ubuntu", ""
		}
		rel := verID
		if parts := strings.Split(verID, "."); len(parts) >= 2 {
			rel = parts[0] + "." + parts[1]
		}
		if isUbuntuLTS(rel) || strings.Contains(strings.ToUpper(prettyName), "LTS") || strings.Contains(strings.ToUpper(verText), "LTS") {
			return "Ubuntu:" + rel + ":LTS", verID
		}
		return "Ubuntu:" + rel, verID
	case "debian":
		if verID == "" {
			return "Debian", ""
		}
		major := strings.SplitN(verID, ".", 2)[0]
		if major == "" {
			return "Debian", verID
		}
		return "Debian:" + major, verID
	default:
		return "", ""
	}
}

// detectDPKGEcosystemVersioned returns the release-qualified OSV.dev ecosystem string
// from osReleasePath, falling back to "Ubuntu"/"Debian" when VERSION_ID is missing.
func detectDPKGEcosystemVersioned(osReleasePath string) string {
	eco, _ := detectDPKGRelease(osReleasePath)
	return eco
}

// detectAlpineEcosystem returns the versioned OSV.dev Alpine ecosystem string
// (e.g. "Alpine:v3.20", "Alpine:Edge"), falling back to "Alpine" when VERSION_ID is absent.
func detectAlpineEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return "Alpine"
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "Alpine"
	}
	var id, verID, prettyName string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			verID = v
		case "PRETTY_NAME":
			prettyName = v
		}
	}
	if id == "alpine" {
		lowerVer := strings.ToLower(verID)
		lowerPretty := strings.ToLower(prettyName)
		if strings.Contains(lowerVer, "_alpha") || strings.Contains(lowerVer, "_beta") ||
			strings.Contains(lowerVer, "edge") || strings.Contains(lowerPretty, "edge") {
			return "Alpine:Edge"
		}
		if verID != "" {
			parts := strings.Split(verID, ".")
			if len(parts) >= 2 && osvIsNumericIdent(parts[0]) && osvIsNumericIdent(parts[1]) {
				return "Alpine:v" + parts[0] + "." + parts[1]
			}
		}
	}
	return "Alpine"
}

// vulnDetectUbuntuPro reports whether Ubuntu Pro / ESM is attached according to
// /var/lib/ubuntu-advantage/status.json.
func vulnDetectUbuntuPro(statusPath string) bool {
	if statusPath == "" {
		return false
	}
	f, err := os.Open(statusPath)
	if err != nil {
		return false
	}
	defer f.Close()
	var st struct {
		Attached bool `json:"attached"`
		Services []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"services"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&st); err != nil {
		return false
	}
	if st.Attached {
		return true
	}
	for _, svc := range st.Services {
		name := strings.ToLower(strings.TrimSpace(svc.Name))
		status := strings.ToLower(strings.TrimSpace(svc.Status))
		if strings.HasPrefix(name, "esm") && status == "enabled" {
			return true
		}
	}
	return false
}

// vulnPromoteUbuntuProEcosystem converts "Ubuntu:20.04:LTS" to "Ubuntu:Pro:20.04:LTS".
func vulnPromoteUbuntuProEcosystem(eco string) string {
	trimmed := strings.TrimSpace(eco)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "ubuntu:") || strings.Contains(lower, ":pro:") {
		return trimmed
	}
	return "Ubuntu:Pro:" + trimmed[len("Ubuntu:"):]
}

// vulnPkgEffectiveEcosystem returns the effective OSV ecosystem for a package,
// promoting Ubuntu:<rel> to Ubuntu:Pro:<rel> when the package carries an +esm version.
func vulnPkgEffectiveEcosystem(pkg PackageRef) string {
	eco := strings.TrimSpace(pkg.Ecosystem)
	if strings.Contains(strings.ToLower(pkg.Version), "+esm") {
		return vulnPromoteUbuntuProEcosystem(eco)
	}
	return eco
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

func readKernelReleaseFromProc(procRoot string) string {
	if procRoot == "" {
		procRoot = "/proc"
	}
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", "kernel", "osrelease"))
	if err == nil {
		if rel := strings.TrimSpace(string(data)); rel != "" {
			return rel
		}
	}
	return ""
}

func defaultRunningKernelRelease() string {
	if rel := readKernelReleaseFromProc("/proc"); rel != "" {
		return rel
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		return strings.TrimSpace(unix.ByteSliceToString(uts.Release[:]))
	}
	return ""
}

func currentRunningKernelRelease() string {
	if fn := runningKernelReleaseFn; fn != nil {
		return strings.TrimSpace(fn())
	}
	return ""
}

var kernelArchSuffixes = []string{
	".x86_64",
	".aarch64",
	".arm64",
	".amd64",
	".ppc64le",
	".s390x",
	".riscv64",
	".i686",
	".i386",
	".armv7hl",
}

func stripKernelArchSuffix(release string) string {
	rel := strings.TrimSpace(release)
	lower := strings.ToLower(rel)
	for _, sfx := range kernelArchSuffixes {
		if idx := strings.Index(lower, sfx); idx > 0 {
			after := idx + len(sfx)
			if after == len(rel) || rel[after] == '+' || rel[after] == '-' {
				return rel[:idx]
			}
		}
	}
	return rel
}

// splitKernelRelease decomposes a Linux `uname -r` release string into:
// - cleanRel: release with trailing RPM-style arch suffix (e.g. .x86_64) stripped
// - abiPrefix: <upstream>-<abi> when the 2nd dash component starts with a digit (e.g. "5.4.0-216", "6.1.0-28", "5.14.0-427.37.1.el9_4")
// - upstream: leading upstream version component before the first '-' (e.g. "5.4.0", "6.6.58")
// - flavor: trailing kernel flavor suffix if present (e.g. "generic", "amd64", "cloud-amd64", "lts")
func splitKernelRelease(release string) (cleanRel, abiPrefix, upstream, flavor string) {
	cleanRel = stripKernelArchSuffix(release)
	if cleanRel == "" {
		return "", "", "", ""
	}
	firstDash := strings.IndexByte(cleanRel, '-')
	if firstDash < 0 {
		return cleanRel, cleanRel, cleanRel, ""
	}
	upstream = cleanRel[:firstDash]
	rest := cleanRel[firstDash+1:]
	if rest == "" {
		return cleanRel, upstream, upstream, ""
	}
	secondDash := strings.IndexByte(rest, '-')
	var abi string
	if secondDash < 0 {
		abi = rest
	} else {
		abi = rest[:secondDash]
		flavor = rest[secondDash+1:]
	}
	if len(abi) > 0 && abi[0] >= '0' && abi[0] <= '9' {
		abiPrefix = upstream + "-" + abi
	} else {
		abiPrefix = upstream
		flavor = rest
	}
	return cleanRel, abiPrefix, upstream, flavor
}

// extractKernelABIPrefix extracts the running kernel ABI prefix from `uname -r`
// (e.g. "5.4.0-216" from "5.4.0-216-generic", "6.1.0-28" from "6.1.0-28-amd64").
func extractKernelABIPrefix(release string) string {
	_, abiPrefix, _, _ := splitKernelRelease(release)
	return abiPrefix
}

// isLinuxKernelPackage reports whether a distro binary/source package represents
// a Linux kernel image, module, header, or signed kernel package.
func isLinuxKernelPackage(binName, srcName string) bool {
	b := strings.ToLower(strings.TrimSpace(binName))
	s := strings.ToLower(strings.TrimSpace(srcName))

	if b == "kernel-srpm-macros" || b == "kernel-rpm-macros" ||
		s == "kernel-srpm-macros" || s == "kernel-rpm-macros" {
		return false
	}

	if b == "kernel" || strings.HasPrefix(b, "kernel-") ||
		strings.HasPrefix(b, "linux-image-") ||
		strings.HasPrefix(b, "linux-modules-") ||
		strings.HasPrefix(b, "linux-headers-") ||
		strings.HasPrefix(b, "linux-objects-") ||
		strings.HasPrefix(b, "linux-buildinfo-") ||
		strings.HasPrefix(b, "linux-tools-") {
		return true
	}

	switch b {
	case "linux-lts", "linux-virt", "linux-edge", "linux-rpi", "linux-rpi2", "linux-rpi4", "linux-stable", "linux-hardened", "linux-vanilla":
		return true
	}
	if strings.HasPrefix(b, "linux-lts-") || strings.HasPrefix(b, "linux-virt-") ||
		strings.HasPrefix(b, "linux-edge-") || strings.HasPrefix(b, "linux-rpi-") {
		return true
	}

	if s == "linux" || s == "linux-signed" || s == "kernel" ||
		strings.HasPrefix(s, "linux-signed-") ||
		strings.HasPrefix(s, "linux-hwe-") ||
		strings.HasPrefix(s, "linux-aws") ||
		strings.HasPrefix(s, "linux-gcp") ||
		strings.HasPrefix(s, "linux-azure") ||
		strings.HasPrefix(s, "linux-kvm") ||
		strings.HasPrefix(s, "linux-oracle") ||
		strings.HasPrefix(s, "linux-ibm") ||
		strings.HasPrefix(s, "linux-lowlatency") ||
		strings.HasPrefix(s, "linux-raspi") ||
		strings.HasPrefix(s, "linux-oem") ||
		strings.HasPrefix(s, "linux-gke") ||
		strings.HasPrefix(s, "linux-intel") ||
		strings.HasPrefix(s, "linux-nvidia") ||
		strings.HasPrefix(s, "kernel-") {
		return true
	}

	switch s {
	case "linux-lts", "linux-virt", "linux-edge", "linux-rpi", "linux-rpi2", "linux-rpi4", "linux-stable", "linux-hardened", "linux-vanilla":
		return true
	}
	return false
}

// kernelTokenMatches reports whether needle appears inside haystack on numeric/dot boundaries
// (so ABI "5.4.0-21" does not falsely match "5.4.0-216").
func kernelTokenMatches(haystack, needle string) bool {
	h := strings.ToLower(strings.TrimSpace(haystack))
	n := strings.ToLower(strings.TrimSpace(needle))
	if h == "" || n == "" {
		return false
	}
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	off := 0
	for off < len(h) {
		idx := strings.Index(h[off:], n)
		if idx < 0 {
			return false
		}
		pos := off + idx
		end := pos + len(n)
		leftOK := pos == 0 || (!isDigit(h[pos-1]) && h[pos-1] != '.')
		rightOK := end == len(h) || !isDigit(h[end])
		if leftOK && rightOK {
			return true
		}
		off = pos + 1
	}
	return false
}

func kernelBinNameHasConflictingFlavor(binName, abiPrefix, flavor string) bool {
	if flavor == "" || abiPrefix == "" {
		return false
	}
	lb := strings.ToLower(strings.TrimSpace(binName))
	la := strings.ToLower(strings.TrimSpace(abiPrefix))
	lf := strings.ToLower(strings.TrimSpace(flavor))
	needle := la + "-"
	idx := strings.Index(lb, needle)
	if idx < 0 {
		return false
	}
	suffix := lb[idx+len(needle):]
	if suffix == "" || suffix == lf || strings.HasPrefix(suffix, lf+"-") ||
		suffix == "common" || strings.HasPrefix(suffix, "common-") {
		return false
	}
	return true
}

func matchesRunningKernel(binName, srcName, binVer, srcVer, runningRelease string, isAPK bool) bool {
	cleanRel, abiPrefix, upstream, flavor := splitKernelRelease(runningRelease)
	if cleanRel == "" {
		return true
	}
	if kernelBinNameHasConflictingFlavor(binName, abiPrefix, flavor) {
		return false
	}
	for _, field := range []string{binName, binVer, srcVer} {
		if kernelTokenMatches(field, cleanRel) {
			return true
		}
	}
	if abiPrefix != "" && abiPrefix != cleanRel {
		for _, field := range []string{binName, binVer, srcVer} {
			if kernelTokenMatches(field, abiPrefix) {
				return true
			}
		}
	}
	if isAPK && upstream != "" {
		if flavor != "" {
			wantPkg := "linux-" + strings.ToLower(flavor)
			lb := strings.ToLower(strings.TrimSpace(binName))
			ls := strings.ToLower(strings.TrimSpace(srcName))
			if strings.HasPrefix(lb, "linux-") && lb != wantPkg && !strings.HasPrefix(lb, wantPkg+"-") &&
				(ls == "" || (ls != wantPkg && !strings.HasPrefix(ls, wantPkg+"-"))) {
				return false
			}
		}
		if kernelTokenMatches(binVer, upstream) || kernelTokenMatches(srcVer, upstream) {
			return true
		}
	}
	return false
}

// parseDPKGQueryOutput parses tab-separated output from:
// dpkg-query -W -f=${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n
// filtering to installed ("ii" and held "hi") packages, querying by source package/version for OSV.dev accuracy,
// matching kernel packages against the running kernel ABI, keeping the highest version per source package,
// counting unique source packages toward maxInventoryPackages, and merging Exposure across binary packages.
func parseDPKGQueryOutput(out []byte, detectedEco string, ports []core.PortExposure, add func(PackageRef)) {
	dpkgParseQueryWithOwners(out, detectedEco, ports, nil, add)
}

func dpkgParseQueryWithOwners(out []byte, detectedEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	dpkgParseQueryWithKernel(out, detectedEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func dpkgParseQueryWithKernel(out []byte, detectedEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxBySource := make(map[string]int)
	skipped := 0
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) < 3 {
			continue
		}
		status := strings.TrimSpace(parts[0])
		if len(status) < 2 || status[1] != 'i' {
			continue
		}
		binName := strings.TrimSpace(parts[1])
		binVer := strings.TrimSpace(parts[2])
		if binName == "" || binVer == "" {
			continue
		}
		srcName := ""
		if len(parts) >= 4 {
			srcName = strings.TrimSpace(parts[3])
			if idx := strings.IndexByte(srcName, ' '); idx > 0 {
				srcName = strings.TrimSpace(srcName[:idx])
			}
		}
		srcVer := ""
		if len(parts) >= 5 {
			srcVer = strings.TrimSpace(parts[4])
		}
		qName := srcName
		if qName == "" {
			qName = binName
		}
		qVer := srcVer
		if qVer == "" {
			qVer = binVer
		}
		if runningKernel != "" && isLinuxKernelPackage(binName, qName) &&
			!matchesRunningKernel(binName, qName, binVer, qVer, runningKernel, false) {
			continue
		}
		eco := detectedEco
		if eco == "" {
			if strings.Contains(strings.ToLower(qVer), "ubuntu") {
				eco = "Ubuntu"
			} else {
				eco = "Debian"
			}
		}
		if strings.Contains(strings.ToLower(qVer), "+esm") || strings.Contains(strings.ToLower(binVer), "+esm") {
			eco = vulnPromoteUbuntuProEcosystem(eco)
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, binName, qName)
		if s2, e2 := correlatePackageExposure(binName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		if qName != binName {
			if s2, e2 := correlatePackageExposure(qName, ports); e2 {
				exposed = true
				svc = mergeServiceNames(svc, s2)
			}
		}
		srcKey := strings.ToLower(qName)
		if idx, exists := idxBySource[srcKey]; exists {
			cur := &entries[idx]
			cmp := dpkgCompareVersion(qVer, cur.Version)
			if cmp > 0 {
				cur.Version = qVer
				cur.Ecosystem = eco
			} else if cmp == 0 && strings.Contains(strings.ToLower(eco), ":pro:") && !strings.Contains(strings.ToLower(cur.Ecosystem), ":pro:") {
				cur.Ecosystem = eco
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			continue
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			continue
		}
		idxBySource[srcKey] = len(entries)
		entries = append(entries, PackageRef{Name: qName, Version: qVer, Ecosystem: eco, Service: svc, Exposed: exposed})
	}
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("dpkg package inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// parseAPKInfoOutput parses `apk info -v` lines of the form `<name>-<ver>-r<rev>`.
func parseAPKInfoOutput(out []byte, alpineEco string, ports []core.PortExposure, add func(PackageRef)) {
	apkParseInfoWithOwners(out, alpineEco, ports, nil, add)
}

func apkParseInfoWithOwners(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	apkParseInfoWithKernel(out, alpineEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func apkParseInfoWithKernel(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	if alpineEco == "" {
		alpineEco = "Alpine"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxByPkg := make(map[string]int)
	skipped := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		m := reAPKPackage.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		pkgName, pkgVer := m[1], m[2]
		if runningKernel != "" && isLinuxKernelPackage(pkgName, pkgName) &&
			!matchesRunningKernel(pkgName, pkgName, pkgVer, pkgVer, runningKernel, true) {
			continue
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, pkgName)
		if s2, e2 := correlatePackageExposure(pkgName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		pkgKey := strings.ToLower(pkgName)
		if idx, exists := idxByPkg[pkgKey]; exists {
			cur := &entries[idx]
			if apkCompareVersion(pkgVer, cur.Version) > 0 {
				cur.Version = pkgVer
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			continue
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			continue
		}
		idxByPkg[pkgKey] = len(entries)
		entries = append(entries, PackageRef{Name: pkgName, Version: pkgVer, Ecosystem: alpineEco, Service: svc, Exposed: exposed})
	}
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("apk package inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// apkParseInstalledDB parses /lib/apk/db/installed stanzas, querying by APK origin (`o:`)
// falling back to binary package (`P:`) for OSV.dev Alpine SecDB accuracy.
func apkParseInstalledDB(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	apkParseInstalledDBWithKernel(out, alpineEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func apkParseInstalledDBWithKernel(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	if alpineEco == "" {
		alpineEco = "Alpine"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxByOrigin := make(map[string]int)
	skipped := 0
	var pkgName, pkgVer, origin string

	flush := func() {
		defer func() {
			pkgName, pkgVer, origin = "", "", ""
		}()
		if pkgName == "" || pkgVer == "" {
			return
		}
		qName := origin
		if qName == "" {
			qName = pkgName
		}
		if runningKernel != "" && isLinuxKernelPackage(pkgName, qName) &&
			!matchesRunningKernel(pkgName, qName, pkgVer, pkgVer, runningKernel, true) {
			return
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, pkgName, qName)
		if s2, e2 := correlatePackageExposure(pkgName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		if qName != pkgName {
			if s2, e2 := correlatePackageExposure(qName, ports); e2 {
				exposed = true
				svc = mergeServiceNames(svc, s2)
			}
		}
		originKey := strings.ToLower(qName)
		if idx, exists := idxByOrigin[originKey]; exists {
			cur := &entries[idx]
			if apkCompareVersion(pkgVer, cur.Version) > 0 {
				cur.Version = pkgVer
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			return
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			return
		}
		idxByOrigin[originKey] = len(entries)
		entries = append(entries, PackageRef{Name: qName, Version: pkgVer, Ecosystem: alpineEco, Service: svc, Exposed: exposed})
	}

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := strings.TrimSpace(line[2:])
		switch line[0] {
		case 'P':
			pkgName = val
		case 'V':
			pkgVer = val
		case 'o':
			origin = val
		}
	}
	flush()
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("apk installed DB inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// detectRPMEcosystem inspects an os-release file and returns the OSV.dev ecosystem string
// for RPM-based distributions (Red Hat, Rocky Linux, AlmaLinux, Fedora, Amazon Linux, etc.).
func detectRPMEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return "Red Hat"
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "Red Hat"
	}
	var id, idLike, verID string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		case "VERSION_ID":
			verID = v
		}
	}
	major := strings.SplitN(verID, ".", 2)[0]
	switch {
	case id == "rhel" || id == "centos":
		return "Red Hat"
	case id == "rocky":
		if major != "" {
			return "Rocky Linux:" + major
		}
		return "Rocky Linux"
	case id == "almalinux" || id == "alma":
		if major != "" {
			return "AlmaLinux:" + major
		}
		return "AlmaLinux"
	case id == "fedora":
		return "Fedora"
	case id == "amzn":
		if major != "" {
			return "Amazon Linux:" + major
		}
		return "Amazon Linux"
	case id == "ol":
		if major != "" {
			return "Oracle Linux:" + major
		}
		return "Oracle Linux"
	case strings.HasPrefix(id, "opensuse"):
		return "openSUSE"
	case id == "sles" || id == "sled":
		return "SUSE"
	}
	switch {
	case strings.Contains(idLike, "rhel") || strings.Contains(idLike, "centos"):
		return "Red Hat"
	case strings.Contains(idLike, "fedora"):
		return "Fedora"
	case strings.Contains(idLike, "suse"):
		return "SUSE"
	default:
		return "Red Hat"
	}
}

// extractRPMSourceName derives the source package name from an RPM SOURCERPM field
// (e.g., "openssl-3.0.7-27.el9.src.rpm" -> "openssl").
func extractRPMSourceName(srcRPM, verRel string) string {
	s := strings.TrimSpace(srcRPM)
	if s == "" || s == "(none)" {
		return ""
	}
	s = strings.TrimSuffix(s, ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	if verRel != "" && strings.HasSuffix(s, "-"+verRel) {
		return strings.TrimSuffix(s, "-"+verRel)
	}
	// Fallback: strip the trailing -<version>-<release> components.
	if i := strings.LastIndexByte(s, '-'); i > 0 {
		if j := strings.LastIndexByte(s[:i], '-'); j > 0 {
			return s[:j]
		}
	}
	return s
}

// parseRPMQueryOutput parses tab-separated output from:
// rpm -qa --qf '%{EPOCH}\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'
// (and remains backward-compatible with 2/3-column '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n').
func parseRPMQueryOutput(out []byte, rpmEco string, ports []core.PortExposure, add func(PackageRef)) {
	rpmParseQueryWithOwners(out, rpmEco, ports, nil, add)
}

func rpmParseQueryWithOwners(out []byte, rpmEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	rpmParseQueryWithKernel(out, rpmEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func rpmParseQueryWithKernel(out []byte, rpmEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	if rpmEco == "" {
		rpmEco = "Red Hat"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxByBin := make(map[string]int)
	skipped := 0
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) < 2 {
			continue
		}
		var epoch, binName, verRel, srcRPM string
		if len(parts) >= 4 {
			epoch = strings.TrimSpace(parts[0])
			binName = strings.TrimSpace(parts[1])
			verRel = strings.TrimSpace(parts[2])
			srcRPM = parts[3]
		} else {
			binName = strings.TrimSpace(parts[0])
			verRel = strings.TrimSpace(parts[1])
			if len(parts) >= 3 {
				srcRPM = parts[2]
			}
		}
		if binName == "" || verRel == "" || binName == "gpg-pubkey" {
			continue
		}
		srcName := extractRPMSourceName(srcRPM, verRel)
		version := verRel
		if epoch != "" && !strings.EqualFold(epoch, "(none)") && !strings.Contains(verRel, ":") {
			if ep, err := strconv.Atoi(epoch); err == nil && ep > 0 {
				version = strconv.Itoa(ep) + ":" + verRel
			}
		}
		if runningKernel != "" && isLinuxKernelPackage(binName, srcName) &&
			!matchesRunningKernel(binName, srcName, version, verRel, runningKernel, false) {
			continue
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, binName, srcName)
		if s2, e2 := correlatePackageExposure(binName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		if srcName != "" && srcName != binName {
			if s2, e2 := correlatePackageExposure(srcName, ports); e2 {
				exposed = true
				svc = mergeServiceNames(svc, s2)
			}
		}
		binKey := strings.ToLower(binName)
		if idx, exists := idxByBin[binKey]; exists {
			cur := &entries[idx]
			if rpmCompareVersion(version, cur.Version) > 0 {
				cur.Version = version
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			continue
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			continue
		}
		idxByBin[binKey] = len(entries)
		entries = append(entries, PackageRef{Name: binName, Version: version, Ecosystem: rpmEco, Service: svc, Exposed: exposed})
	}
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("rpm package inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// mapSharedLibToPackages maps a loaded shared library basename (e.g. "libssl.so.3")
// to canonical package names across Debian/Ubuntu, RPM, and Alpine ecosystems.
func mapSharedLibToPackages(soBase string) []string {
	lower := strings.ToLower(strings.TrimSpace(soBase))
	if !strings.Contains(lower, ".so") {
		return nil
	}
	switch {
	case strings.HasPrefix(lower, "libssl.so"):
		return []string{"openssl", "libssl"}
	case strings.HasPrefix(lower, "libcrypto.so"):
		return []string{"openssl", "libcrypto"}
	case strings.HasPrefix(lower, "libc.so"):
		return []string{"glibc", "libc6"}
	case strings.HasPrefix(lower, "ld-musl"):
		return []string{"musl"}
	case strings.HasPrefix(lower, "libcurl.so") || strings.HasPrefix(lower, "libcurl-"):
		return []string{"curl", "libcurl"}
	case strings.HasPrefix(lower, "libssh2.so") || strings.HasPrefix(lower, "libssh2-"):
		return []string{"libssh2"}
	case strings.HasPrefix(lower, "libssh.so") || strings.HasPrefix(lower, "libssh-"):
		return []string{"libssh"}
	case strings.HasPrefix(lower, "libpq.so"):
		return []string{"postgresql", "libpq"}
	case strings.HasPrefix(lower, "libxml2.so"):
		return []string{"libxml2"}
	case strings.HasPrefix(lower, "libexpat.so"):
		return []string{"expat", "libexpat"}
	case strings.HasPrefix(lower, "libz.so"):
		return []string{"zlib"}
	case strings.HasPrefix(lower, "libnghttp2.so"):
		return []string{"nghttp2", "libnghttp2"}
	case strings.HasPrefix(lower, "libpcre2"):
		return []string{"pcre2", "libpcre2"}
	case strings.HasPrefix(lower, "libgnutls.so"):
		return []string{"gnutls28", "gnutls"}
	case strings.HasPrefix(lower, "libsystemd.so"):
		return []string{"systemd"}
	default:
		return nil
	}
}

// parseProcMapsLibraries extracts unique mapped library package names from a /proc/<pid>/maps stream.
func parseProcMapsLibraries(r io.Reader) []string {
	seen := make(map[string]struct{})
	var out []string
	scanner := bufio.NewScanner(io.LimitReader(r, maxProcMapsBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.Contains(line, ".so") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := strings.Join(fields[5:], " ")
		path = strings.TrimSuffix(path, " (deleted)")
		if !strings.HasPrefix(path, "/") {
			continue
		}
		base := filepath.Base(path)
		for _, pkg := range mapSharedLibToPackages(base) {
			if _, ok := seen[pkg]; !ok {
				seen[pkg] = struct{}{}
				out = append(out, pkg)
			}
		}
	}
	return out
}

// collectExposedLibraries inspects /proc/<pid>/maps for every public-listening PID
// and returns a map of exposed library package name -> listening service name.
func collectExposedLibraries(procRoot string, ports []core.PortExposure) map[string]string {
	if len(ports) == 0 {
		return nil
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	exposed := make(map[string]string)
	seenPID := make(map[int]struct{})
	for _, pe := range ports {
		if !pe.Public || pe.PID <= 0 {
			continue
		}
		if _, done := seenPID[pe.PID]; done {
			continue
		}
		seenPID[pe.PID] = struct{}{}
		f, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pe.PID), "maps"))
		if err != nil {
			continue
		}
		libs := parseProcMapsLibraries(f)
		_ = f.Close()
		svc := pe.ProcessName
		for _, pkg := range libs {
			if prev, exists := exposed[pkg]; !exists {
				exposed[pkg] = svc
			} else if svc != "" {
				exposed[pkg] = mergeServiceNames(prev, svc)
			}
		}
	}
	return exposed
}

// matchExposedLibrary checks whether pkgName matches a shared library package loaded by a public listener.
func matchExposedLibrary(pkgName string, exposedLibs map[string]string) (service string, exposed bool) {
	if len(exposedLibs) == 0 {
		return "", false
	}
	lowerPkg := strings.ToLower(strings.TrimSpace(pkgName))
	if lowerPkg == "" {
		return "", false
	}
	if svc, ok := exposedLibs[lowerPkg]; ok {
		return svc, true
	}
	for libPkg, svc := range exposedLibs {
		if len(libPkg) < 3 {
			continue
		}
		// Never let bare "libc" over-match unrelated packages like "libc-ares*".
		if libPkg == "libc" {
			if strings.HasPrefix(lowerPkg, "libc") && len(lowerPkg) > 4 && lowerPkg[4] >= '0' && lowerPkg[4] <= '9' {
				return svc, true
			}
			continue
		}
		if strings.HasPrefix(lowerPkg, libPkg) && len(lowerPkg) > len(libPkg) {
			next := lowerPkg[len(libPkg)]
			if next == '-' || next == '_' || next == '.' || next == ':' || (next >= '0' && next <= '9') {
				return svc, true
			}
		}
	}
	return "", false
}

func pkgLookupOwnerExposure(ownerPkgs map[string]string, names ...string) (string, bool) {
	if len(ownerPkgs) == 0 {
		return "", false
	}
	var svc string
	exposed := false
	for _, n := range names {
		key := strings.ToLower(strings.TrimSpace(n))
		if key == "" {
			continue
		}
		if s, ok := ownerPkgs[key]; ok {
			exposed = true
			svc = mergeServiceNames(svc, s)
		}
	}
	return svc, exposed
}

func pkgParseDPKGOwnerOutput(out []byte) []string {
	var pkgs []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "diversion ") || strings.HasPrefix(line, "local diversion ") {
			continue
		}
		left, _, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		for _, tok := range strings.Split(left, ",") {
			p := strings.TrimSpace(tok)
			if archIdx := strings.IndexByte(p, ':'); archIdx > 0 {
				p = strings.TrimSpace(p[:archIdx])
			}
			if p == "" {
				continue
			}
			lp := strings.ToLower(p)
			if _, dup := seen[lp]; !dup {
				seen[lp] = struct{}{}
				pkgs = append(pkgs, p)
			}
		}
	}
	return pkgs
}

func pkgParseRPMOwnerOutput(out []byte) []string {
	var pkgs []string
	seen := make(map[string]struct{})
	addName := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || n == "(none)" || n == "gpg-pubkey" {
			return
		}
		ln := strings.ToLower(n)
		if _, dup := seen[ln]; !dup {
			seen[ln] = struct{}{}
			pkgs = append(pkgs, n)
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		addName(parts[0])
		if len(parts) >= 2 {
			addName(extractRPMSourceName(parts[1], ""))
		}
	}
	return pkgs
}

func pkgParseAPKOwnerOutput(out []byte) []string {
	var pkgs []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		_, right, ok := strings.Cut(line, " is owned by ")
		if !ok {
			continue
		}
		owner := strings.TrimSpace(right)
		if m := reAPKPackage.FindStringSubmatch(owner); len(m) == 3 {
			owner = m[1]
		}
		if owner == "" {
			continue
		}
		lo := strings.ToLower(owner)
		if _, dup := seen[lo]; !dup {
			seen[lo] = struct{}{}
			pkgs = append(pkgs, owner)
		}
	}
	return pkgs
}

// pkgDefaultResolveExeOwners resolves the distro package(s) owning a listener executable path
// using dpkg -S / rpm -qf / apk info --who-owns with a short 2s timeout.
func pkgDefaultResolveExeOwners(ctx context.Context, exePath string) []string {
	p := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(exePath), " (deleted)"))
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "-") {
		return nil
	}
	candidates := []string{p}
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" && resolved != p && strings.HasPrefix(resolved, "/") {
		candidates = append(candidates, resolved)
	}
	// Handle Debian/Ubuntu /usr-merge path aliases (/usr/sbin/X <-> /sbin/X).
	if strings.HasPrefix(p, "/usr/bin/") || strings.HasPrefix(p, "/usr/sbin/") || strings.HasPrefix(p, "/usr/lib/") {
		candidates = append(candidates, strings.TrimPrefix(p, "/usr"))
	} else if strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") || strings.HasPrefix(p, "/lib/") {
		candidates = append(candidates, "/usr"+p)
	}

	if _, err := exec.LookPath("dpkg"); err == nil {
		for _, cand := range candidates {
			cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			out, err := exec.CommandContext(cmdCtx, "dpkg", "-S", "--", cand).Output()
			cancel()
			if err == nil {
				if pkgs := pkgParseDPKGOwnerOutput(out); len(pkgs) > 0 {
					return pkgs
				}
			}
		}
		return nil
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		for _, cand := range candidates {
			cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			out, err := exec.CommandContext(cmdCtx, "rpm", "-qf", "--qf", "%{NAME}\t%{SOURCERPM}\n", "--", cand).Output()
			cancel()
			if err == nil {
				if pkgs := pkgParseRPMOwnerOutput(out); len(pkgs) > 0 {
					return pkgs
				}
			}
		}
		return nil
	}
	if _, err := exec.LookPath("apk"); err == nil {
		for _, cand := range candidates {
			cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			out, err := exec.CommandContext(cmdCtx, "apk", "info", "--who-owns", "--", cand).Output()
			cancel()
			if err == nil {
				if pkgs := pkgParseAPKOwnerOutput(out); len(pkgs) > 0 {
					return pkgs
				}
			}
		}
	}
	return nil
}

// pkgCollectExposedOwners resolves /proc/<pid>/exe owning packages at most once per
// unique public listener executable path.
func pkgCollectExposedOwners(ctx context.Context, procRoot string, ports []core.PortExposure, resolver func(context.Context, string) []string) map[string]string {
	if len(ports) == 0 || resolver == nil {
		return nil
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	resolvedByExe := make(map[string][]string)
	owners := make(map[string]string)
	for _, pe := range ports {
		if !pe.Public || pe.PID <= 0 {
			continue
		}
		linkPath := filepath.Join(procRoot, strconv.Itoa(pe.PID), "exe")
		target, err := os.Readlink(linkPath)
		if err != nil {
			continue
		}
		exe := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(target), " (deleted)"))
		if exe == "" || !strings.HasPrefix(exe, "/") {
			continue
		}
		pkgs, done := resolvedByExe[exe]
		if !done {
			pkgs = resolver(ctx, exe)
			resolvedByExe[exe] = pkgs
		}
		svc := pe.ProcessName
		for _, pkg := range pkgs {
			key := strings.ToLower(strings.TrimSpace(pkg))
			if key == "" {
				continue
			}
			if prev, ok := owners[key]; !ok {
				owners[key] = svc
			} else if svc != "" {
				owners[key] = mergeServiceNames(prev, svc)
			}
		}
	}
	return owners
}

// CollectInventory gathers dpkg/apk/rpm packages, loaded shared libraries from public listeners,
// /proc/<pid>/exe owning packages, and Go buildinfo from listening service binaries.
func (c *VulnsCollector) CollectInventory(ctx context.Context) []PackageRef {
	c.mu.RLock()
	portsFn := c.portsFn
	osReleasePath := c.osReleasePath
	procRoot := c.procRoot
	apkDBPath := c.apkInstalledPath
	uaStatusPath := c.ubuntuProStatusPath
	exeOwnerFn := c.exeOwnerFn
	goInspectFn := c.goInspectFn
	kernelFn := c.runningKernelReleaseFn
	c.mu.RUnlock()
	if procRoot == "" {
		procRoot = "/proc"
	}
	if apkDBPath == "" {
		apkDBPath = apkDefaultInstalledDBPath
	}
	if uaStatusPath == "" {
		uaStatusPath = vulnDefaultUbuntuProStatusPath
	}
	if exeOwnerFn == nil {
		exeOwnerFn = pkgDefaultResolveExeOwners
	}
	if goInspectFn == nil {
		goInspectFn = InspectGoBinary
	}
	var runningKernel string
	if kernelFn != nil {
		runningKernel = strings.TrimSpace(kernelFn())
	} else if filepath.Clean(procRoot) != "/proc" {
		runningKernel = readKernelReleaseFromProc(procRoot)
	} else {
		runningKernel = currentRunningKernelRelease()
	}

	var ports []core.PortExposure
	if portsFn != nil {
		ports = portsFn()
	}
	exposedLibs := collectExposedLibraries(procRoot, ports)
	exposedOwners := pkgCollectExposedOwners(ctx, procRoot, ports, exeOwnerFn)

	var pkgs []PackageRef
	seenIdx := make(map[string]int)
	add := func(p PackageRef) {
		if p.Name == "" || p.Version == "" {
			return
		}
		if len(exposedOwners) > 0 {
			if svc, ok := pkgLookupOwnerExposure(exposedOwners, p.Name); ok {
				p.Exposed = true
				p.Service = mergeServiceNames(p.Service, svc)
			}
		}
		if !p.Exposed && len(exposedLibs) > 0 {
			if svc, ok := matchExposedLibrary(p.Name, exposedLibs); ok {
				p.Exposed = true
				p.Service = mergeServiceNames(p.Service, svc)
			}
		}
		key := p.Ecosystem + ":" + p.Name + "@" + p.Version
		if idx, ok := seenIdx[key]; ok {
			if p.Exposed {
				pkgs[idx].Exposed = true
			}
			if p.Service != "" {
				pkgs[idx].Service = mergeServiceNames(pkgs[idx].Service, p.Service)
			}
			return
		}
		seenIdx[key] = len(pkgs)
		pkgs = append(pkgs, p)
	}

	// 1. Go debug/buildinfo from listening PIDs, deduplicated by (PID, exe).
	type vulnGoInspectKey struct {
		pid int
		exe string
	}
	type vulnGoInspectRes struct {
		refs []PackageRef
		err  error
	}
	inspectedGo := make(map[vulnGoInspectKey]vulnGoInspectRes)
	for _, pe := range ports {
		if pe.PID <= 0 {
			continue
		}
		// Open /proc/<pid>/exe directly so replaced/deleted running binaries still reflect the live ELF.
		exePath := filepath.Join(procRoot, strconv.Itoa(pe.PID), "exe")
		resolvedExe, err := os.Readlink(exePath)
		if err != nil || resolvedExe == "" {
			resolvedExe = exePath
		}
		gk := vulnGoInspectKey{pid: pe.PID, exe: resolvedExe}
		res, done := inspectedGo[gk]
		if !done {
			refs, ierr := goInspectFn(exePath)
			res = vulnGoInspectRes{refs: refs, err: ierr}
			inspectedGo[gk] = res
		}
		if res.err != nil {
			continue
		}
		for _, r := range res.refs {
			r.Service = pe.ProcessName
			r.Exposed = pe.Public
			r.BinaryAge = pe.BinaryAgeDays
			add(r)
		}
	}

	// 2. Debian/Ubuntu packages (dpkg-query) - installed ("ii") and held ("hi"), keyed by source package for OSV.dev.
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		detectedEco := detectDPKGEcosystemVersioned(osReleasePath)
		if vulnDetectUbuntuPro(uaStatusPath) {
			detectedEco = vulnPromoteUbuntuProEcosystem(detectedEco)
		}
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := exec.CommandContext(cmdCtx, "dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n").Output()
		cancel()
		if err == nil {
			dpkgParseQueryWithKernel(out, detectedEco, ports, exposedOwners, runningKernel, add)
		}
	}

	// 3. Alpine packages: parse /lib/apk/db/installed (preserves o: origin) when readable,
	// falling back to `apk info -v`.
	alpineEco := detectAlpineEcosystem(osReleasePath)
	if apkData, err := os.ReadFile(apkDBPath); err == nil && len(apkData) > 0 {
		apkParseInstalledDBWithKernel(apkData, alpineEco, ports, exposedOwners, runningKernel, add)
	} else if _, err := exec.LookPath("apk"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := exec.CommandContext(cmdCtx, "apk", "info", "-v").Output()
		cancel()
		if err == nil {
			apkParseInfoWithKernel(out, alpineEco, ports, exposedOwners, runningKernel, add)
		}
	}

	// 4. RPM-based distros (RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux, SUSE) if rpm is present.
	if _, err := exec.LookPath("rpm"); err == nil {
		rpmEco := detectRPMEcosystem(osReleasePath)
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := exec.CommandContext(cmdCtx, "rpm", "-qa", "--qf", "%{EPOCH}\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n").Output()
		cancel()
		if err == nil {
			rpmParseQueryWithKernel(out, rpmEco, ports, exposedOwners, runningKernel, add)
		}
	}

	return pkgs
}

var servicePackageAliases = map[string][]string{
	"nginx":           {"nginx"},
	"php":             {"php", "php-fpm"},
	"openssh":         {"sshd"},
	"sshd":            {"sshd"},
	"caddy":           {"caddy"},
	"postgres":        {"postgres", "postmaster"},
	"postgresql":      {"postgres", "postmaster"},
	"redis":           {"redis-server", "redis"},
	"docker":          {"dockerd", "docker-proxy"},
	"docker-ce":       {"dockerd", "docker-proxy"},
	"docker.io":       {"dockerd", "docker-proxy"},
	"apache":          {"apache2", "httpd"},
	"apache2":         {"apache2", "httpd"},
	"httpd":           {"apache2", "httpd"},
	"bind9":           {"named"},
	"bind":            {"named"},
	"postfix":         {"master", "smtpd", "qmgr"},
	"mysql":           {"mysqld", "mariadbd"},
	"mysql-8.0":       {"mysqld", "mariadbd"},
	"mariadb":         {"mariadbd", "mysqld"},
	"openjdk":         {"java"},
	"rabbitmq-server": {"beam.smp", "beam"},
	"rabbitmq":        {"beam.smp", "beam"},
	"erlang":          {"beam.smp", "beam"},
	"openldap":        {"slapd"},
	"slapd":           {"slapd"},
	"samba":           {"smbd", "nmbd"},
	"varnish":         {"varnishd"},
	"uvicorn":         {"uvicorn"},
	"gunicorn":        {"gunicorn"},
}

func pkgIsSepByte(c byte) bool {
	return c == '-' || c == '_' || c == '.' || c == ':'
}

func pkgTokenHasBoundary(s, prefix string) bool {
	if s == prefix {
		return true
	}
	if strings.HasPrefix(s, prefix) && len(s) > len(prefix) {
		return pkgIsSepByte(s[len(prefix)])
	}
	return false
}

func pkgTokenHasBoundaryOrDigit(s, prefix string) bool {
	if pkgTokenHasBoundary(s, prefix) {
		return true
	}
	if strings.HasPrefix(s, prefix) && len(s) > len(prefix) {
		next := s[len(prefix)]
		return next >= '0' && next <= '9'
	}
	return false
}

// pkgIsInterpreterOrAmbiguousProc identifies runtimes or generic daemon names whose
// raw proc prefix should NOT match arbitrary `<proc>-*` library packages.
func pkgIsInterpreterOrAmbiguousProc(proc string) bool {
	switch proc {
	case "node", "nodejs", "python", "python2", "python3", "java", "ruby", "perl", "master", "named", "beam", "beam.smp":
		return true
	}
	if strings.HasPrefix(proc, "python") && len(proc) > len("python") {
		rest := proc[len("python"):]
		if rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
	}
	return false
}

// pkgMatchesRuntime strictly matches interpreter runtime packages (e.g., python3.12, nodejs)
// without over-matching unrelated library packages (python3-apt, node-lodash).
func pkgMatchesRuntime(lowerPkg, runtime string) bool {
	switch runtime {
	case "python":
		if lowerPkg == "python" || lowerPkg == "python2" || lowerPkg == "python3" {
			return true
		}
		if !strings.HasPrefix(lowerPkg, "python") {
			return false
		}
		rest := lowerPkg[len("python"):]
		// Allow version digits/dots (python3.12, python2.7) and core runtime subpackages (-minimal/-defaults/-stdlib).
		i := 0
		for i < len(rest) && ((rest[i] >= '0' && rest[i] <= '9') || rest[i] == '.') {
			i++
		}
		if i == 0 {
			return false
		}
		suffix := rest[i:]
		return suffix == "" || suffix == "-minimal" || suffix == "-defaults" || suffix == "-stdlib"
	case "node":
		if lowerPkg == "node" || lowerPkg == "nodejs" {
			return true
		}
		if strings.HasPrefix(lowerPkg, "nodejs") && len(lowerPkg) > len("nodejs") {
			next := lowerPkg[len("nodejs")]
			return pkgIsSepByte(next) || (next >= '0' && next <= '9')
		}
		return false
	default:
		return false
	}
}

func pkgProcMatchesAlias(proc, alias string) bool {
	if proc == alias {
		return true
	}
	// Short/ambiguous daemon names must match exactly or at a separator boundary, never via substring.
	switch alias {
	case "master", "named", "java", "node", "beam", "beam.smp", "slapd", "smbd", "nmbd", "varnishd", "sshd", "mysqld", "mariadbd", "dockerd", "docker-proxy":
		return pkgTokenHasBoundary(proc, alias)
	default:
		return pkgTokenHasBoundaryOrDigit(proc, alias)
	}
}

func packageMatchesProcName(lowerPkg, proc string) bool {
	if lowerPkg == "" || proc == "" {
		return false
	}
	if lowerPkg == proc {
		return true
	}
	if pkgIsInterpreterOrAmbiguousProc(proc) {
		return false
	}
	// Require separator boundary (or version digit) and >=4 chars to avoid short dpkg name FPs
	// (e.g. "ed" in "redis-server", "at" in "tomcat", "apr" in "haproxy", "dd" in "caddy").
	if len(proc) >= 4 && pkgTokenHasBoundaryOrDigit(lowerPkg, proc) {
		return true
	}
	if len(lowerPkg) >= 4 && !pkgIsInterpreterOrAmbiguousProc(lowerPkg) {
		if strings.HasPrefix(proc, lowerPkg+"-") || strings.HasPrefix(proc, lowerPkg+"_") ||
			strings.HasPrefix(proc, lowerPkg+".") || strings.HasPrefix(proc, lowerPkg+":") ||
			strings.HasSuffix(proc, "-"+lowerPkg) || strings.HasSuffix(proc, "_"+lowerPkg) ||
			strings.Contains(proc, "-"+lowerPkg+"-") {
			return true
		}
	}
	return false
}

func correlatePackageExposure(pkgName string, ports []core.PortExposure) (service string, exposed bool) {
	if len(ports) == 0 {
		return "", false
	}
	lowerPkg := strings.ToLower(strings.TrimSpace(pkgName))
	if lowerPkg == "" {
		return "", false
	}
	for _, pe := range ports {
		if !pe.Public {
			continue
		}
		proc := strings.ToLower(strings.TrimSpace(pe.ProcessName))
		if proc == "" {
			continue
		}
		if packageMatchesProcName(lowerPkg, proc) {
			return pe.ProcessName, true
		}
		// Strict runtime matching for python/node so python3-* / node-* libraries do not over-match.
		if (pkgProcMatchesAlias(proc, "python") || pkgProcMatchesAlias(proc, "uvicorn") || pkgProcMatchesAlias(proc, "gunicorn")) &&
			pkgMatchesRuntime(lowerPkg, "python") {
			return pe.ProcessName, true
		}
		if (pkgProcMatchesAlias(proc, "node") || pkgProcMatchesAlias(proc, "nodejs")) &&
			pkgMatchesRuntime(lowerPkg, "node") {
			return pe.ProcessName, true
		}
		// Match RPM/Debian java-*-openjdk packages when java is listening.
		if pkgProcMatchesAlias(proc, "java") && strings.Contains(lowerPkg, "-openjdk") {
			return pe.ProcessName, true
		}
		for pkgPrefix, procNames := range servicePackageAliases {
			matchedPkg := false
			switch pkgPrefix {
			case "php", "postgres", "postgresql", "mysql", "mariadb", "apache", "openjdk", "erlang", "samba", "varnish", "redis", "openssh", "nginx":
				matchedPkg = pkgTokenHasBoundaryOrDigit(lowerPkg, pkgPrefix)
			default:
				matchedPkg = pkgTokenHasBoundary(lowerPkg, pkgPrefix)
			}
			if matchedPkg {
				for _, pn := range procNames {
					if pkgProcMatchesAlias(proc, pn) {
						return pe.ProcessName, true
					}
				}
			}
		}
	}
	return "", false
}

// vulnNormalizeGoVersion strips ` X:...` GOEXPERIMENT suffixes and normalizes
// Go toolchain version strings to SemVer (e.g. "go1.23rc1" -> "1.23.0-rc.1",
// "go1.23beta2" -> "1.23.0-beta.2", "go1.23" -> "1.23.0").
func vulnNormalizeGoVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, " \t"); idx > 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "go")
	s = strings.TrimPrefix(s, "v")
	if m := vulnReGoPre.FindStringSubmatch(s); len(m) == 6 {
		patch := m[3]
		if patch == "" {
			patch = "0"
		}
		return fmt.Sprintf("%s.%s.%s-%s.%s", m[1], m[2], patch, m[4], m[5])
	}
	if m := vulnReGoTwoPart.FindStringSubmatch(s); len(m) == 3 {
		return m[1] + "." + m[2] + ".0"
	}
	return s
}

func extractGoModuleRefs(info *debug.BuildInfo, ageDays float64) []PackageRef {
	var refs []PackageRef
	if info == nil {
		return nil
	}
	if info.GoVersion != "" {
		if normVer := vulnNormalizeGoVersion(info.GoVersion); normVer != "" {
			refs = append(refs, PackageRef{
				Name:      "stdlib",
				Version:   normVer,
				Ecosystem: "Go",
				BinaryAge: ageDays,
			})
		}
	}
	if info.Main.Path != "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		refs = append(refs, PackageRef{
			Name:      info.Main.Path,
			Version:   info.Main.Version,
			Ecosystem: "Go",
			BinaryAge: ageDays,
		})
	}
	for _, dep := range info.Deps {
		effective := dep
		if dep.Replace != nil {
			effective = dep.Replace
		}
		if effective.Path == "" || effective.Version == "" || effective.Version == "(devel)" {
			continue
		}
		refs = append(refs, PackageRef{
			Name:      effective.Path,
			Version:   effective.Version,
			Ecosystem: "Go",
			BinaryAge: ageDays,
		})
	}
	return refs
}

// InspectGoBinary parses embedded Go buildinfo from an ELF binary path without executing it.
func InspectGoBinary(binPath string) ([]PackageRef, error) {
	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		return nil, err
	}
	var ageDays float64
	if fi, err := os.Stat(binPath); err == nil {
		ageDays = round2(time.Since(fi.ModTime()).Hours() / 24.0)
	}
	return extractGoModuleRefs(info, ageDays), nil
}

// FetchCISAKEV downloads the CISA Known Exploited Vulnerabilities catalog and returns CVE IDs.
func (c *VulnsCollector) FetchCISAKEV(ctx context.Context) (map[string]struct{}, error) {
	c.mu.RLock()
	url := c.kevURL
	client := c.httpClient
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("KEV fetch status %d", resp.StatusCode)
	}
	var payload struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	set := make(map[string]struct{}, len(payload.Vulnerabilities))
	for _, v := range payload.Vulnerabilities {
		if v.CVEID != "" {
			set[strings.ToUpper(strings.TrimSpace(v.CVEID))] = struct{}{}
		}
	}
	return set, nil
}

type osvQueryItem struct {
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
	Package   struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name,omitempty"`
		Ecosystem string `json:"ecosystem,omitempty"`
	} `json:"package,omitzero"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	} `json:"ranges,omitempty"`
	EcosystemSpecific struct {
		UbuntuPriority string `json:"ubuntu_priority,omitempty"`
		Severity       string `json:"severity,omitempty"`
		Urgency        string `json:"urgency,omitempty"`
		Binaries       []struct {
			BinaryName    string `json:"binary_name,omitempty"`
			BinaryVersion string `json:"binary_version,omitempty"`
		} `json:"binaries,omitempty"`
		Imports []struct {
			Path   string   `json:"path,omitempty"`
			GOOS   []string `json:"goos,omitempty"`
			GOARCH []string `json:"goarch,omitempty"`
		} `json:"imports,omitempty"`
	} `json:"ecosystem_specific,omitzero"`
	DatabaseSpecific struct {
		UbuntuPriority string `json:"ubuntu_priority,omitempty"`
		Severity       string `json:"severity,omitempty"`
	} `json:"database_specific,omitzero"`
}

type osvVuln struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified,omitempty"`
	Withdrawn string   `json:"withdrawn,omitempty"`
	Aliases   []string `json:"aliases,omitempty"`
	Upstream  []string `json:"upstream,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Details   string   `json:"details,omitempty"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity,omitempty"`
	DatabaseSpecific struct {
		Severity       string `json:"severity,omitempty"`
		UbuntuPriority string `json:"ubuntu_priority,omitempty"`
	} `json:"database_specific,omitzero"`
	EcosystemSpecific struct {
		Severity       string `json:"severity,omitempty"`
		UbuntuPriority string `json:"ubuntu_priority,omitempty"`
	} `json:"ecosystem_specific,omitzero"`
	Affected []osvAffected `json:"affected,omitempty"`
}

type osvDetailCacheEntry struct {
	Vuln     osvVuln `json:"vuln"`
	LastUsed int64   `json:"last_used"`
}

type osvDetailCacheFile struct {
	Version    int                   `json:"version"`
	Ecosystems []string              `json:"ecosystems,omitempty"`
	Entries    []osvDetailCacheEntry `json:"entries"`
}

type vulnKEVCacheFile struct {
	UpdatedAt time.Time `json:"updated_at"`
	CVEs      []string  `json:"cves"`
}

func (v osvVuln) isStub() bool {
	return v.Withdrawn == "" && len(v.Aliases) == 0 && len(v.Upstream) == 0 && v.Summary == "" && v.Details == "" &&
		len(v.Affected) == 0 && len(v.Severity) == 0 &&
		v.DatabaseSpecific.Severity == "" && v.DatabaseSpecific.UbuntuPriority == "" &&
		v.EcosystemSpecific.Severity == "" && v.EcosystemSpecific.UbuntuPriority == ""
}

type osvBatchResult struct {
	Vulns         []osvVuln `json:"vulns"`
	NextPageToken string    `json:"next_page_token,omitempty"`
}

type osvBatchResp struct {
	Results []osvBatchResult `json:"results"`
}

var highValuePkgPrefixes = []string{
	"linux",
	"openssl",
	"openssh",
	"glibc",
	"nginx",
	"caddy",
	"php",
	"postgresql",
	"redis",
	"docker",
	"stdlib",
}

func isHighValuePackage(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, p := range highValuePkgPrefixes {
		if lower == p {
			return true
		}
		if strings.HasPrefix(lower, p) && len(lower) > len(p) {
			next := lower[len(p)]
			if next == '-' || next == '_' || next == '.' || (next >= '0' && next <= '9') {
				return true
			}
		}
	}
	return false
}

func stubMatchesKEV(v osvVuln, kevSet map[string]struct{}) bool {
	if len(kevSet) == 0 {
		return false
	}
	if norm := normalizeCVEID(v.ID); norm != "" {
		if _, ok := kevSet[norm]; ok {
			return true
		}
	}
	if _, ok := kevSet[strings.ToUpper(strings.TrimSpace(v.ID))]; ok {
		return true
	}
	for _, a := range v.Aliases {
		if _, ok := kevSet[normalizeCVEID(a)]; ok {
			return true
		}
	}
	for _, u := range v.Upstream {
		if _, ok := kevSet[normalizeCVEID(u)]; ok {
			return true
		}
	}
	return false
}

// isPriorityOSVAdvisoryID reports whether an OSV querybatch stub ID is a GHSA-*, GO-*, or CVE-*
// advisory whose detail record should be fetched ahead of unexposed distro-only stubs (e.g.,
// UBUNTU-CVE-*, DEBIAN-CVE-*, USN-*, DSA-*) because querybatch stubs omit aliases and can hide
// CISA KEV mappings behind GHSA-*/GO-* IDs.
func isPriorityOSVAdvisoryID(id string) bool {
	up := strings.ToUpper(strings.TrimSpace(id))
	return strings.HasPrefix(up, "GHSA-") ||
		strings.HasPrefix(up, "GO-") ||
		strings.HasPrefix(up, "CVE-")
}

func deriveOSVVulnBaseURL(batchURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(batchURL), "/")
	if strings.HasSuffix(trimmed, "/querybatch") {
		return strings.TrimSuffix(trimmed, "/querybatch") + "/vulns/"
	}
	return trimmed + "/vulns/"
}

func vulnTruncateUTF8(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func collectHostEcosystems(pkgs []PackageRef) []string {
	if len(pkgs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(eco string) {
		eco = strings.TrimSpace(eco)
		if eco == "" {
			return
		}
		key := strings.ToLower(eco)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, eco)
	}
	for _, p := range pkgs {
		add(p.Ecosystem)
		add(vulnPkgEffectiveEcosystem(p))
	}
	sort.Strings(out)
	return out
}

func osvMatchesAnyHostEcosystem(affEco string, hostEcosystems []string) bool {
	affEco = strings.TrimSpace(affEco)
	if affEco == "" || strings.EqualFold(affEco, "Go") {
		return true
	}
	for _, hostEco := range hostEcosystems {
		if osvEcosystemMatches(affEco, hostEco) {
			return true
		}
	}
	return false
}

func osvHostEcosystemsCovered(cachedEcosystems, currentHostEcosystems []string) bool {
	if len(cachedEcosystems) == 0 || len(currentHostEcosystems) == 0 {
		return true
	}
	for _, cur := range currentHostEcosystems {
		cur = strings.TrimSpace(cur)
		if cur == "" || strings.EqualFold(cur, "Go") {
			continue
		}
		covered := false
		for _, cached := range cachedEcosystems {
			if osvEcosystemMatches(cur, cached) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func osvAffectedQualitativeLabel(aff osvAffected) (string, float64) {
	bestLabel := ""
	bestScore := 0.0
	for _, candidate := range []string{
		aff.EcosystemSpecific.UbuntuPriority,
		aff.EcosystemSpecific.Urgency,
		aff.EcosystemSpecific.Severity,
		aff.DatabaseSpecific.UbuntuPriority,
		aff.DatabaseSpecific.Severity,
	} {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "" {
			continue
		}
		if score := parseQualitativeSeverity(trimmed); score > bestScore {
			bestScore = score
			bestLabel = trimmed
		}
	}
	return bestLabel, bestScore
}

func hoistAffectedQualitativeSeverity(affected []osvAffected, hostEcosystems []string) string {
	if len(hostEcosystems) > 0 {
		bestLabel := ""
		bestScore := 0.0
		for _, aff := range affected {
			if aff.Package.Ecosystem != "" && !osvMatchesAnyHostEcosystem(aff.Package.Ecosystem, hostEcosystems) {
				continue
			}
			if label, score := osvAffectedQualitativeLabel(aff); score > bestScore {
				bestScore = score
				bestLabel = label
			}
		}
		if bestLabel != "" {
			return bestLabel
		}
	}
	bestLabel := ""
	bestScore := 0.0
	for _, aff := range affected {
		if label, score := osvAffectedQualitativeLabel(aff); score > bestScore {
			bestScore = score
			bestLabel = label
		}
	}
	return bestLabel
}

func osvAffectedDedupKey(aff osvAffected) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(aff.Package.Ecosystem))
	b.WriteByte('\x00')
	b.WriteString(strings.ToLower(aff.Package.Name))
	for _, r := range aff.Ranges {
		b.WriteByte('\x01')
		b.WriteString(strings.ToUpper(r.Type))
		for _, ev := range r.Events {
			b.WriteByte('\x02')
			b.WriteString(ev.Introduced)
			b.WriteByte('\x03')
			b.WriteString(ev.Fixed)
			b.WriteByte('\x04')
			b.WriteString(ev.LastAffected)
		}
	}
	for _, imp := range aff.EcosystemSpecific.Imports {
		b.WriteByte('\x05')
		b.WriteString(strings.Join(imp.GOOS, ","))
		b.WriteByte('\x06')
		b.WriteString(strings.Join(imp.GOARCH, ","))
	}
	return b.String()
}

func mergeOSVAffectedBinaries(dst *osvAffected, extra []struct {
	BinaryName    string `json:"binary_name,omitempty"`
	BinaryVersion string `json:"binary_version,omitempty"`
}) {
	if len(extra) == 0 || len(dst.EcosystemSpecific.Binaries) >= maxOSVBinariesPerAff {
		return
	}
	seen := make(map[string]struct{}, len(dst.EcosystemSpecific.Binaries)+len(extra))
	if dst.Package.Name != "" {
		seen[strings.ToLower(dst.Package.Name)] = struct{}{}
	}
	for _, b := range dst.EcosystemSpecific.Binaries {
		seen[strings.ToLower(b.BinaryName)] = struct{}{}
	}
	for _, b := range extra {
		if len(dst.EcosystemSpecific.Binaries) >= maxOSVBinariesPerAff {
			break
		}
		bn := strings.TrimSpace(b.BinaryName)
		if bn == "" {
			continue
		}
		k := strings.ToLower(bn)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		dst.EcosystemSpecific.Binaries = append(dst.EcosystemSpecific.Binaries, struct {
			BinaryName    string `json:"binary_name,omitempty"`
			BinaryVersion string `json:"binary_version,omitempty"`
		}{BinaryName: bn})
	}
}

func osvCompactAffectedForHost(affected []osvAffected, hostEcosystems []string) []osvAffected {
	if len(affected) == 0 {
		return nil
	}
	deduped := make([]osvAffected, 0, min(len(affected), maxOSVAffectedPerVuln))
	seenKey := make(map[string]int, min(len(affected), maxOSVAffectedPerVuln))

	for _, aff := range affected {
		var compact osvAffected
		compact.Package.Name = strings.TrimSpace(aff.Package.Name)
		compact.Package.Ecosystem = strings.TrimSpace(aff.Package.Ecosystem)
		if len(hostEcosystems) > 0 && compact.Package.Ecosystem != "" &&
			!osvMatchesAnyHostEcosystem(compact.Package.Ecosystem, hostEcosystems) {
			continue
		}

		for _, r := range aff.Ranges {
			rType := strings.TrimSpace(r.Type)
			if strings.EqualFold(rType, "GIT") {
				continue
			}
			var evs []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			}
			hasFixed := false
			for _, ev := range r.Events {
				intro := strings.TrimSpace(ev.Introduced)
				fixed := strings.TrimSpace(ev.Fixed)
				last := strings.TrimSpace(ev.LastAffected)
				if intro == "" && fixed == "" && last == "" {
					continue
				}
				if fixed != "" {
					hasFixed = true
				}
				evs = append(evs, struct {
					Introduced   string `json:"introduced,omitempty"`
					Fixed        string `json:"fixed,omitempty"`
					LastAffected string `json:"last_affected,omitempty"`
				}{
					Introduced:   intro,
					Fixed:        fixed,
					LastAffected: last,
				})
			}
			if len(evs) > 0 && hasFixed {
				compact.Ranges = append(compact.Ranges, struct {
					Type   string `json:"type"`
					Events []struct {
						Introduced   string `json:"introduced,omitempty"`
						Fixed        string `json:"fixed,omitempty"`
						LastAffected string `json:"last_affected,omitempty"`
					} `json:"events"`
				}{
					Type:   rType,
					Events: evs,
				})
			}
		}

		if len(aff.EcosystemSpecific.Binaries) > 0 {
			seenBin := make(map[string]struct{}, min(len(aff.EcosystemSpecific.Binaries), maxOSVBinariesPerAff)+1)
			if compact.Package.Name != "" {
				seenBin[strings.ToLower(compact.Package.Name)] = struct{}{}
			}
			for _, b := range aff.EcosystemSpecific.Binaries {
				if len(compact.EcosystemSpecific.Binaries) >= maxOSVBinariesPerAff {
					break
				}
				bn := strings.TrimSpace(b.BinaryName)
				if bn == "" {
					continue
				}
				k := strings.ToLower(bn)
				if _, dup := seenBin[k]; dup {
					continue
				}
				seenBin[k] = struct{}{}
				compact.EcosystemSpecific.Binaries = append(compact.EcosystemSpecific.Binaries, struct {
					BinaryName    string `json:"binary_name,omitempty"`
					BinaryVersion string `json:"binary_version,omitempty"`
				}{
					BinaryName: bn,
				})
			}
		}

		// Preserve GOOS and GOARCH applicability for Go advisories in 1 compact entry (strip Path & Symbols).
		if len(aff.EcosystemSpecific.Imports) > 0 {
			appliesLinux := false
			var firstNonLinux string
			allRestrictArch := true
			seenArch := make(map[string]struct{})
			var arches []string
			for _, imp := range aff.EcosystemSpecific.Imports {
				if len(imp.GOOS) == 0 {
					appliesLinux = true
				} else if !appliesLinux {
					for _, osName := range imp.GOOS {
						trimmed := strings.TrimSpace(osName)
						if strings.EqualFold(trimmed, "linux") {
							appliesLinux = true
							break
						}
						if firstNonLinux == "" && trimmed != "" {
							firstNonLinux = trimmed
						}
					}
				}
				if len(imp.GOARCH) == 0 {
					allRestrictArch = false
				} else if allRestrictArch {
					for _, arch := range imp.GOARCH {
						trimmed := strings.TrimSpace(arch)
						if trimmed == "" {
							continue
						}
						k := strings.ToLower(trimmed)
						if _, dup := seenArch[k]; !dup && len(arches) < 8 {
							seenArch[k] = struct{}{}
							arches = append(arches, trimmed)
						}
					}
				}
			}
			goos := []string{"linux"}
			if !appliesLinux && firstNonLinux != "" {
				goos = []string{firstNonLinux}
			}
			var goarch []string
			if allRestrictArch && len(arches) > 0 {
				goarch = arches
			}
			compact.EcosystemSpecific.Imports = []struct {
				Path   string   `json:"path,omitempty"`
				GOOS   []string `json:"goos,omitempty"`
				GOARCH []string `json:"goarch,omitempty"`
			}{
				{GOOS: goos, GOARCH: goarch},
			}
		}

		if len(compact.Ranges) == 0 && len(compact.EcosystemSpecific.Binaries) == 0 &&
			len(compact.EcosystemSpecific.Imports) == 0 {
			continue
		}

		key := osvAffectedDedupKey(compact)
		if idx, dup := seenKey[key]; dup {
			mergeOSVAffectedBinaries(&deduped[idx], compact.EcosystemSpecific.Binaries)
			continue
		}
		seenKey[key] = len(deduped)
		deduped = append(deduped, compact)
	}

	if len(deduped) == 0 {
		return nil
	}

	// Prioritize entries with Ranges/Imports ahead of binaries-only entries, capped at maxOSVAffectedPerVuln.
	out := make([]osvAffected, 0, min(len(deduped), maxOSVAffectedPerVuln))
	for _, aff := range deduped {
		if len(aff.Ranges) > 0 || len(aff.EcosystemSpecific.Imports) > 0 {
			out = append(out, aff)
			if len(out) >= maxOSVAffectedPerVuln {
				return out
			}
		}
	}
	for _, aff := range deduped {
		if len(aff.Ranges) == 0 && len(aff.EcosystemSpecific.Imports) == 0 {
			out = append(out, aff)
			if len(out) >= maxOSVAffectedPerVuln {
				return out
			}
		}
	}
	return out
}

func compactOSVVuln(v osvVuln) osvVuln {
	return compactOSVVulnForHost(v, nil)
}

func compactOSVVulnForHost(v osvVuln, hostEcosystems []string) osvVuln {
	var out osvVuln
	out.ID = strings.TrimSpace(v.ID)
	out.Modified = strings.TrimSpace(v.Modified)
	out.Withdrawn = strings.TrimSpace(v.Withdrawn)
	if len(v.Aliases) > 0 {
		seen := make(map[string]struct{}, len(v.Aliases))
		for _, a := range v.Aliases {
			t := strings.TrimSpace(a)
			if t == "" {
				continue
			}
			if _, dup := seen[t]; dup {
				continue
			}
			seen[t] = struct{}{}
			out.Aliases = append(out.Aliases, t)
		}
	}
	if len(v.Upstream) > 0 {
		seen := make(map[string]struct{}, len(v.Upstream))
		for _, u := range v.Upstream {
			t := strings.TrimSpace(u)
			if t == "" {
				continue
			}
			if _, dup := seen[t]; dup {
				continue
			}
			seen[t] = struct{}{}
			out.Upstream = append(out.Upstream, t)
		}
	}
	summary := strings.TrimSpace(v.Summary)
	if summary == "" {
		summary = strings.TrimSpace(v.Details)
	}
	out.Summary = vulnTruncateUTF8(summary, vulnMaxSummaryBytes)
	// Details is dropped after compacting into Summary to keep RSS and disk cache small.
	for _, s := range v.Severity {
		score := strings.TrimSpace(s.Score)
		if score == "" {
			continue
		}
		out.Severity = append(out.Severity, struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		}{
			Type:  strings.TrimSpace(s.Type),
			Score: score,
		})
	}
	if parseOSVCVSS(osvVuln{Severity: out.Severity}, false) == 0 {
		out.DatabaseSpecific.Severity = strings.TrimSpace(v.DatabaseSpecific.Severity)
		out.DatabaseSpecific.UbuntuPriority = strings.TrimSpace(v.DatabaseSpecific.UbuntuPriority)
		out.EcosystemSpecific.Severity = strings.TrimSpace(v.EcosystemSpecific.Severity)
		out.EcosystemSpecific.UbuntuPriority = strings.TrimSpace(v.EcosystemSpecific.UbuntuPriority)
		if parseOSVCVSS(out, false) == 0 {
			if hoisted := hoistAffectedQualitativeSeverity(v.Affected, hostEcosystems); hoisted != "" {
				out.EcosystemSpecific.Severity = hoisted
			}
		}
	}
	out.Affected = osvCompactAffectedForHost(v.Affected, hostEcosystems)
	return out
}

func vulnWriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vigil-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *VulnsCollector) osvDetailCachePath() string {
	if c.cachePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.cachePath), vulnDetailCacheFilename)
}

func (c *VulnsCollector) vulnKEVCachePath() string {
	if c.cachePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.cachePath), vulnKEVCacheFilename)
}

func (c *VulnsCollector) vulnTouchLocked(id string) {
	if c.vulnCacheTouch == nil {
		c.vulnCacheTouch = make(map[string]int64)
	}
	ts := time.Now().UnixNano()
	if ts <= c.vulnCacheSeq {
		ts = c.vulnCacheSeq + 1
	}
	c.vulnCacheSeq = ts
	c.vulnCacheTouch[id] = ts
}

func (c *VulnsCollector) vulnEvictLocked(keepID string) {
	if len(c.vulnCache) <= maxVulnCacheEntries {
		return
	}
	type kv struct {
		id    string
		touch int64
	}
	items := make([]kv, 0, len(c.vulnCache))
	for k := range c.vulnCache {
		if k == keepID {
			continue
		}
		items = append(items, kv{id: k, touch: c.vulnCacheTouch[k]})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].touch != items[j].touch {
			return items[i].touch < items[j].touch
		}
		return items[i].id < items[j].id
	})
	excess := len(c.vulnCache) - maxVulnCacheEntries
	for i := 0; i < excess && i < len(items); i++ {
		delete(c.vulnCache, items[i].id)
		delete(c.vulnCacheTouch, items[i].id)
	}
}

func (c *VulnsCollector) detailCacheByteBudget() int {
	c.mu.RLock()
	budget := c.maxDetailCacheBytes
	c.mu.RUnlock()
	if budget <= 0 {
		return maxOSVDetailCacheBytes
	}
	return budget
}

func (c *VulnsCollector) ensureOSVDetailCacheLoaded(hostEcosystems []string) {
	c.mu.RLock()
	loaded := c.vulnCacheLoaded
	c.mu.RUnlock()
	if loaded {
		if len(hostEcosystems) > 0 {
			c.mu.Lock()
			if len(c.detailCacheEcosystems) == 0 {
				c.detailCacheEcosystems = append([]string(nil), hostEcosystems...)
			}
			c.mu.Unlock()
		}
		return
	}

	path := c.osvDetailCachePath()
	var parsed osvDetailCacheFile
	var rawSize int
	if path != "" {
		if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
			rawSize = len(data)
			_ = json.Unmarshal(data, &parsed)
		}
	}

	budget := c.detailCacheByteBudget()
	ecoCovered := osvHostEcosystemsCovered(parsed.Ecosystems, hostEcosystems)
	needsRewrite := false

	c.mu.Lock()
	if c.vulnCacheLoaded {
		c.mu.Unlock()
		return
	}
	c.vulnCacheLoaded = true
	if c.vulnCache == nil {
		c.vulnCache = make(map[string]osvVuln)
	}
	if c.vulnCacheTouch == nil {
		c.vulnCacheTouch = make(map[string]int64)
	}
	if len(hostEcosystems) > 0 {
		c.detailCacheEcosystems = append([]string(nil), hostEcosystems...)
	} else if len(parsed.Ecosystems) > 0 {
		c.detailCacheEcosystems = append([]string(nil), parsed.Ecosystems...)
	}
	if ecoCovered {
		for _, entry := range parsed.Entries {
			id := strings.TrimSpace(entry.Vuln.ID)
			if id == "" {
				continue
			}
			// Never overwrite an entry already seeded in memory.
			if _, exists := c.vulnCache[id]; exists {
				continue
			}
			c.vulnCache[id] = compactOSVVulnForHost(entry.Vuln, hostEcosystems)
			touch := entry.LastUsed
			if touch <= 0 {
				touch = 1
			}
			c.vulnCacheTouch[id] = touch
			if touch > c.vulnCacheSeq {
				c.vulnCacheSeq = touch
			}
		}
	}
	c.vulnEvictLocked("")
	if rawSize > 0 && (rawSize > budget || (len(parsed.Entries) > 0 && (parsed.Version < osvDetailCacheVersion || !ecoCovered))) {
		needsRewrite = true
	}
	c.mu.Unlock()

	if needsRewrite {
		c.saveOSVDetailCache()
	}
}

func (c *VulnsCollector) saveOSVDetailCache() {
	path := c.osvDetailCachePath()
	if path == "" {
		return
	}
	budget := c.detailCacheByteBudget()

	c.mu.RLock()
	entries := make([]osvDetailCacheEntry, 0, len(c.vulnCache))
	for id, v := range c.vulnCache {
		if id == "" {
			continue
		}
		entries = append(entries, osvDetailCacheEntry{
			Vuln:     v,
			LastUsed: c.vulnCacheTouch[id],
		})
	}
	ecosystems := append([]string(nil), c.detailCacheEcosystems...)
	c.mu.RUnlock()

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].LastUsed != entries[j].LastUsed {
			return entries[i].LastUsed < entries[j].LastUsed
		}
		return entries[i].Vuln.ID < entries[j].Vuln.ID
	})

	var evicted []osvDetailCacheEntry
	if len(entries) > maxVulnCacheEntries {
		cut := len(entries) - maxVulnCacheEntries
		evicted = append(evicted, entries[:cut]...)
		entries = entries[cut:]
	}

	var prefixBuf bytes.Buffer
	prefixBuf.WriteString(`{"version":`)
	prefixBuf.WriteString(strconv.Itoa(osvDetailCacheVersion))
	if len(ecosystems) > 0 {
		ecoBytes, err := json.Marshal(ecosystems)
		if err != nil {
			return
		}
		prefixBuf.WriteString(`,"ecosystems":`)
		prefixBuf.Write(ecoBytes)
	}
	prefixBuf.WriteString(`,"entries":[`)
	prefix := prefixBuf.Bytes()
	const suffix = `]}`

	totalBytes := len(prefix) + len(suffix)
	keptRev := make([][]byte, 0, len(entries))
	cutIdx := 0
	for i := len(entries) - 1; i >= 0; i-- {
		raw, err := json.Marshal(entries[i])
		if err != nil {
			continue
		}
		needed := len(raw)
		if len(keptRev) > 0 {
			needed++ // ',' separator
		}
		if totalBytes+needed > budget {
			cutIdx = i + 1
			break
		}
		totalBytes += needed
		keptRev = append(keptRev, raw)
	}
	if cutIdx > 0 {
		evicted = append(evicted, entries[:cutIdx]...)
	}

	var out bytes.Buffer
	out.Grow(totalBytes)
	out.Write(prefix)
	for j := len(keptRev) - 1; j >= 0; j-- {
		if j < len(keptRev)-1 {
			out.WriteByte(',')
		}
		out.Write(keptRev[j])
	}
	out.WriteString(suffix)

	if len(evicted) > 0 {
		c.mu.Lock()
		for _, ev := range evicted {
			if c.vulnCacheTouch[ev.Vuln.ID] == ev.LastUsed {
				delete(c.vulnCache, ev.Vuln.ID)
				delete(c.vulnCacheTouch, ev.Vuln.ID)
			}
		}
		c.mu.Unlock()
	}

	_ = vulnWriteFileAtomic(path, out.Bytes(), 0o600)
}

func (c *VulnsCollector) saveKEVCache(kevSet map[string]struct{}) {
	path := c.vulnKEVCachePath()
	if path == "" || len(kevSet) == 0 {
		return
	}
	cves := make([]string, 0, len(kevSet))
	for id := range kevSet {
		cves = append(cves, id)
	}
	sort.Strings(cves)
	data, err := json.Marshal(vulnKEVCacheFile{
		UpdatedAt: c.now(),
		CVEs:      cves,
	})
	if err == nil {
		_ = vulnWriteFileAtomic(path, data, 0o600)
	}
}

func (c *VulnsCollector) getOrLoadKEVCache() map[string]struct{} {
	now := c.now()
	c.mu.Lock()
	if len(c.kevSet) > 0 {
		if !c.kevUpdatedAt.IsZero() && now.Sub(c.kevUpdatedAt) <= vulnKEVCacheTTL {
			out := make(map[string]struct{}, len(c.kevSet))
			for k := range c.kevSet {
				out[k] = struct{}{}
			}
			c.mu.Unlock()
			return out
		}
		// In-memory KEV cache expired past 24h TTL.
		c.kevSet = make(map[string]struct{})
		c.kevUpdatedAt = time.Time{}
		c.kevLoaded = false
	}
	alreadyLoaded := c.kevLoaded
	c.mu.Unlock()
	if alreadyLoaded {
		return nil
	}

	path := c.vulnKEVCachePath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	var cached vulnKEVCacheFile
	if err := json.Unmarshal(data, &cached); err != nil || len(cached.CVEs) == 0 {
		return nil
	}
	if cached.UpdatedAt.IsZero() || now.Sub(cached.UpdatedAt) > vulnKEVCacheTTL {
		slog.Warn("persisted cisa-kev.json cache expired past 24h TTL; ignoring", "path", path, "updated_at", cached.UpdatedAt, "ttl", vulnKEVCacheTTL)
		c.mu.Lock()
		c.kevSet = make(map[string]struct{})
		c.kevUpdatedAt = time.Time{}
		c.kevLoaded = true
		c.mu.Unlock()
		return nil
	}
	set := make(map[string]struct{}, len(cached.CVEs))
	for _, id := range cached.CVEs {
		if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" {
			set[norm] = struct{}{}
		}
	}
	c.mu.Lock()
	if len(c.kevSet) == 0 && len(set) > 0 {
		c.kevSet = set
		c.kevUpdatedAt = cached.UpdatedAt
	}
	c.kevLoaded = true
	c.mu.Unlock()
	return set
}

func (c *VulnsCollector) fetchOSVVulnDetail(ctx context.Context, client *http.Client, baseURL, id, expectedModified string, hostEcosystems []string) (osvVuln, bool) {
	if id == "" || strings.Contains(id, "/") || strings.Contains(id, "..") {
		return osvVuln{}, false
	}
	c.mu.Lock()
	cached, ok := c.vulnCache[id]
	if ok && (expectedModified == "" || cached.Modified == expectedModified) {
		c.vulnTouchLocked(id)
		c.mu.Unlock()
		return cached, true
	}
	c.mu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+url.PathEscape(id), nil)
	if err != nil {
		return osvVuln{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return osvVuln{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return osvVuln{}, false
	}
	var detail osvVuln
	if err := json.NewDecoder(io.LimitReader(resp.Body, osvMaxDetailBodyBytes)).Decode(&detail); err != nil {
		return osvVuln{}, false
	}
	if detail.ID == "" {
		detail.ID = id
	}
	if detail.Modified == "" && expectedModified != "" {
		detail.Modified = expectedModified
	}
	detail = compactOSVVulnForHost(detail, hostEcosystems)
	c.mu.Lock()
	if c.vulnCache == nil {
		c.vulnCache = make(map[string]osvVuln)
	}
	c.vulnCache[id] = detail
	c.vulnTouchLocked(id)
	c.vulnEvictLocked(id)
	c.mu.Unlock()
	return detail, true
}

// enrichOSVStubs hydrates OSV querybatch {id, modified} stubs from the persistent detail cache
// and bounded concurrent GET /v1/vulns/<id> calls. Returns partial=true when stubs were
// truncated by maxVulnDetailFetch or any detail fetch failed/was canceled.
func (c *VulnsCollector) enrichOSVStubs(ctx context.Context, client *http.Client, batchURL string, pkgs []PackageRef, batches []osvBatchResp, kevSet map[string]struct{}) bool {
	hostEcosystems := collectHostEcosystems(pkgs)
	c.ensureOSVDetailCacheLoaded(hostEcosystems)

	// Pass 1: hydrate fresh cache hits in-place BEFORE counting toward maxVulnDetailFetch.
	hydrated := make(map[string]struct{})
	c.mu.Lock()
	for bi := range batches {
		for ri := range batches[bi].Results {
			for vi := range batches[bi].Results[ri].Vulns {
				v := batches[bi].Results[ri].Vulns[vi]
				if v.ID == "" || !v.isStub() {
					continue
				}
				if cached, ok := c.vulnCache[v.ID]; ok && (v.Modified == "" || cached.Modified == v.Modified) {
					c.vulnTouchLocked(v.ID)
					batches[bi].Results[ri].Vulns[vi] = cached
					hydrated[v.ID] = struct{}{}
				}
			}
		}
	}
	c.mu.Unlock()

	// Pass 2: collect remaining uncached/stale stubs up to maxVulnDetailFetch, prioritizing:
	// (0) KEV+Exposed, (1) KEV, (2) Exposed+GHSA/GO/CVE, (3) Exposed, (4) Listening+GHSA/GO/CVE,
	// (5) Listening, (6) GHSA/GO/CVE+High-value, (7) GHSA/GO/CVE, (8) High-value distro, (9) Rest.
	// Placing exposed/listening findings and GHSA-*/GO-*/CVE-* stubs ahead of unexposed distro-only
	// stubs prevents querybatch stubs (which omit aliases) from starving GHSA/GO KEV resolution.
	type stubReq struct {
		id       string
		modified string
	}
	const numTiers = 10
	tiers := make([][]stubReq, numTiers)
	bestTier := make(map[string]int)
	modifiedByID := make(map[string]string)

	for bi, b := range batches {
		baseIdx := bi * osvBatchChunkSize
		for ri, res := range b.Results {
			pkgIdx := baseIdx + ri
			exposed := pkgIdx < len(pkgs) && pkgs[pkgIdx].Exposed
			listening := pkgIdx < len(pkgs) && strings.TrimSpace(pkgs[pkgIdx].Service) != ""
			highVal := pkgIdx < len(pkgs) && isHighValuePackage(pkgs[pkgIdx].Name)
			for _, v := range res.Vulns {
				if v.ID == "" || !v.isStub() {
					continue
				}
				if _, ok := hydrated[v.ID]; ok {
					continue
				}
				isKEV := stubMatchesKEV(v, kevSet)
				priorityID := isPriorityOSVAdvisoryID(v.ID)
				tier := 9
				switch {
				case isKEV && exposed:
					tier = 0
				case isKEV:
					tier = 1
				case exposed && priorityID:
					tier = 2
				case exposed:
					tier = 3
				case listening && priorityID:
					tier = 4
				case listening:
					tier = 5
				case priorityID && highVal:
					tier = 6
				case priorityID:
					tier = 7
				case highVal:
					tier = 8
				}
				if prev, ok := bestTier[v.ID]; !ok || tier < prev {
					bestTier[v.ID] = tier
					modifiedByID[v.ID] = v.Modified
					tiers[tier] = append(tiers[tier], stubReq{id: v.ID, modified: v.Modified})
				}
			}
		}
	}

	truncated := len(bestTier) > maxVulnDetailFetch
	seen := make(map[string]struct{}, maxVulnDetailFetch)
	var todo []stubReq
	for t := 0; t < numTiers && len(todo) < maxVulnDetailFetch; t++ {
		for _, item := range tiers[t] {
			if _, ok := seen[item.id]; ok {
				continue
			}
			seen[item.id] = struct{}{}
			item.modified = modifiedByID[item.id]
			todo = append(todo, item)
			if len(todo) >= maxVulnDetailFetch {
				break
			}
		}
	}
	if len(todo) == 0 {
		return truncated
	}

	baseURL := deriveOSVVulnBaseURL(batchURL)
	fetched := make(map[string]osvVuln, len(todo))
	var fmu sync.Mutex
	var failed atomic.Int32
	sem := make(chan struct{}, vulnDetailConc)
	var wg sync.WaitGroup
	for _, item := range todo {
		item := item
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				failed.Add(1)
				return
			}
			if d, ok := c.fetchOSVVulnDetail(ctx, client, baseURL, item.id, item.modified, hostEcosystems); ok {
				fmu.Lock()
				fetched[item.id] = d
				fmu.Unlock()
			} else {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()

	if len(fetched) > 0 {
		c.saveOSVDetailCache()
		for bi := range batches {
			for ri := range batches[bi].Results {
				for vi := range batches[bi].Results[ri].Vulns {
					v := batches[bi].Results[ri].Vulns[vi]
					if v.isStub() {
						if d, ok := fetched[v.ID]; ok {
							batches[bi].Results[ri].Vulns[vi] = d
						}
					}
				}
			}
		}
	}
	return truncated || failed.Load() > 0 || len(fetched) < len(todo)
}

// cvss31Roundup implements the FIRST CVSS v3.1 Appendix A Roundup function.
func cvss31Roundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return float64((intInput/10000)+1) / 10.0
}

// parseCVSS3Vector computes the FIRST CVSS v3.0 / v3.1 Base Score from a vector string
// such as "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H". Returns 0 for invalid vectors.
func parseCVSS3Vector(vec string) float64 {
	vec = strings.TrimSpace(vec)
	var rest string
	switch {
	case strings.HasPrefix(vec, "CVSS:3.1/"):
		rest = strings.TrimPrefix(vec, "CVSS:3.1/")
	case strings.HasPrefix(vec, "CVSS:3.0/"):
		rest = strings.TrimPrefix(vec, "CVSS:3.0/")
	default:
		return 0.0
	}

	metrics := make(map[string]string, 8)
	for _, part := range strings.Split(rest, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return 0.0
		}
		metrics[k] = v
	}

	var av float64
	switch metrics["AV"] {
	case "N":
		av = 0.85
	case "A":
		av = 0.62
	case "L":
		av = 0.55
	case "P":
		av = 0.2
	default:
		return 0.0
	}

	var ac float64
	switch metrics["AC"] {
	case "L":
		ac = 0.77
	case "H":
		ac = 0.44
	default:
		return 0.0
	}

	var scopeChanged bool
	switch metrics["S"] {
	case "U":
		scopeChanged = false
	case "C":
		scopeChanged = true
	default:
		return 0.0
	}

	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scopeChanged {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scopeChanged {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0.0
	}

	var ui float64
	switch metrics["UI"] {
	case "N":
		ui = 0.85
	case "R":
		ui = 0.62
	default:
		return 0.0
	}

	ciaWeight := func(val string) (float64, bool) {
		switch val {
		case "H":
			return 0.56, true
		case "L":
			return 0.22, true
		case "N":
			return 0.0, true
		default:
			return 0.0, false
		}
	}
	c, okC := ciaWeight(metrics["C"])
	i, okI := ciaWeight(metrics["I"])
	a, okA := ciaWeight(metrics["A"])
	if !okC || !okI || !okA {
		return 0.0
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if !scopeChanged {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0
	}

	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if !scopeChanged {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return cvss31Roundup(raw)
}

// parseCVSS4Vector extracts a fallback Base Score estimate from a CVSS:4.0/... vector string
// when no CVSS v3.x or numeric score is available. Returns 0 for invalid or zero-impact vectors.
func parseCVSS4Vector(vec string) float64 {
	vec = strings.TrimSpace(vec)
	if !strings.HasPrefix(vec, "CVSS:4.0/") {
		return 0.0
	}
	rest := strings.TrimPrefix(vec, "CVSS:4.0/")
	metrics := make(map[string]string, 12)
	for _, part := range strings.Split(rest, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return 0.0
		}
		metrics[k] = v
	}

	var av float64
	switch metrics["AV"] {
	case "N":
		av = 0.85
	case "A":
		av = 0.62
	case "L":
		av = 0.55
	case "P":
		av = 0.20
	default:
		return 0.0
	}

	var ac float64
	switch metrics["AC"] {
	case "L":
		ac = 0.77
	case "H":
		ac = 0.44
	default:
		return 0.0
	}

	// Attack Requirements (AT): Present lowers exploitability.
	atFactor := 1.0
	switch metrics["AT"] {
	case "N":
		atFactor = 1.0
	case "P":
		atFactor = 0.78
	default:
		return 0.0
	}

	subsequentImpact := func(val string) (float64, bool) {
		switch val {
		case "H":
			return 0.56, true
		case "L":
			return 0.22, true
		case "N":
			return 0.0, true
		default:
			return 0.0, false
		}
	}
	vc, okVC := subsequentImpact(metrics["VC"])
	vi, okVI := subsequentImpact(metrics["VI"])
	va, okVA := subsequentImpact(metrics["VA"])
	sc, okSC := subsequentImpact(metrics["SC"])
	si, okSI := subsequentImpact(metrics["SI"])
	sa, okSA := subsequentImpact(metrics["SA"])
	if !okVC || !okVI || !okVA || !okSC || !okSI || !okSA {
		return 0.0
	}
	if vc == 0 && vi == 0 && va == 0 && sc == 0 && si == 0 && sa == 0 {
		return 0.0
	}

	scopeChanged := sc > 0 || si > 0 || sa > 0
	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scopeChanged {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scopeChanged {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0.0
	}

	var ui float64
	switch metrics["UI"] {
	case "N":
		ui = 0.85
	case "P":
		ui = 0.68
	case "A":
		ui = 0.58
	default:
		return 0.0
	}

	c := math.Max(vc, sc)
	i := math.Max(vi, si)
	a := math.Max(va, sa)
	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if !scopeChanged {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0
	}
	exploitability := 8.22 * av * ac * atFactor * pr * ui
	var raw float64
	if !scopeChanged {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return cvss31Roundup(raw)
}

func parseQualitativeSeverity(label string) float64 {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "critical":
		return 9.0
	case "high":
		return 7.5
	case "medium", "moderate":
		return 5.5
	case "low":
		return 3.0
	case "negligible", "unimportant":
		return 1.0
	default:
		return 0.0
	}
}

func parseOSVCVSS(v osvVuln, isKEV bool) float64 {
	return parseOSVCVSSForPkg(v, PackageRef{}, isKEV)
}

func parseOSVCVSSForPkg(v osvVuln, pkg PackageRef, isKEV bool) float64 {
	bestCVSS := 0.0
	bestCVSS4 := 0.0
	for _, s := range v.Severity {
		score := strings.TrimSpace(s.Score)
		if score == "" {
			continue
		}
		if strings.HasPrefix(score, "CVSS:3.0/") || strings.HasPrefix(score, "CVSS:3.1/") {
			if val := parseCVSS3Vector(score); val > bestCVSS {
				bestCVSS = val
			}
			continue
		}
		if strings.HasPrefix(score, "CVSS:4.0/") {
			if val := parseCVSS4Vector(score); val > bestCVSS4 {
				bestCVSS4 = val
			}
			continue
		}
		if val, err := strconv.ParseFloat(score, 64); err == nil && val > 0 && val <= 10.0 {
			if val > bestCVSS {
				bestCVSS = val
			}
		}
	}
	if bestCVSS > 0 {
		return bestCVSS
	}
	if bestCVSS4 > 0 {
		return bestCVSS4
	}

	for _, s := range v.Severity {
		if val := parseQualitativeSeverity(s.Score); val > 0 {
			return val
		}
	}
	for _, candidate := range []string{
		v.DatabaseSpecific.UbuntuPriority,
		v.DatabaseSpecific.Severity,
		v.EcosystemSpecific.UbuntuPriority,
		v.EcosystemSpecific.Severity,
	} {
		if val := parseQualitativeSeverity(candidate); val > 0 {
			return val
		}
	}

	affScore := func(aff osvAffected) float64 {
		best := 0.0
		for _, candidate := range []string{
			aff.EcosystemSpecific.UbuntuPriority,
			aff.EcosystemSpecific.Urgency,
			aff.EcosystemSpecific.Severity,
			aff.DatabaseSpecific.UbuntuPriority,
			aff.DatabaseSpecific.Severity,
		} {
			if val := parseQualitativeSeverity(candidate); val > best {
				best = val
			}
		}
		return best
	}

	if hostEco := vulnPkgEffectiveEcosystem(pkg); hostEco != "" {
		bestMatched := 0.0
		for _, aff := range v.Affected {
			if aff.Package.Ecosystem != "" && !osvEcosystemMatches(aff.Package.Ecosystem, hostEco) {
				continue
			}
			if val := affScore(aff); val > bestMatched {
				bestMatched = val
			}
		}
		if bestMatched > 0 {
			return bestMatched
		}
	}

	bestAff := 0.0
	for _, aff := range v.Affected {
		if val := affScore(aff); val > bestAff {
			bestAff = val
		}
	}
	if bestAff > 0 {
		return bestAff
	}
	if isKEV {
		return 9.0
	}
	return 0.0
}

func normalizeOSVEcosystem(eco string) string {
	s := strings.ToLower(strings.TrimSpace(eco))
	if strings.HasPrefix(s, "ubuntu:pro:") {
		rest := strings.TrimPrefix(s, "ubuntu:pro:")
		rest = strings.TrimSuffix(rest, ":lts")
		if rest != "" && !strings.Contains(rest, ":") {
			return "ubuntu:pro:" + rest
		}
		return s
	}
	if strings.HasPrefix(s, "ubuntu:") && strings.HasSuffix(s, ":lts") {
		base := strings.TrimSuffix(s, ":lts")
		if strings.Count(base, ":") == 1 {
			return base
		}
	}
	return s
}

func osvEcosystemMatches(affEco, hostEco string) bool {
	a := strings.ToLower(strings.TrimSpace(affEco))
	h := strings.ToLower(strings.TrimSpace(hostEco))
	if a == "" {
		return true
	}
	if h == "" {
		return false
	}
	if a == h {
		return true
	}
	affIsPro := strings.Contains(a, ":pro:") || strings.Contains(a, "esm")
	hostIsPro := strings.Contains(h, ":pro:") || strings.Contains(h, "esm")
	if affIsPro && !hostIsPro {
		return false
	}
	normA := normalizeOSVEcosystem(a)
	normH := normalizeOSVEcosystem(h)
	if normA == normH {
		return true
	}
	// Ubuntu Pro hosts also receive standard Ubuntu updates for the same release.
	if hostIsPro && !affIsPro && strings.HasPrefix(normH, "ubuntu:pro:") {
		baseHost := "ubuntu:" + strings.TrimPrefix(normH, "ubuntu:pro:")
		return normA == baseHost
	}
	return false
}

func osvIsNumericIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSemverTuple(v string) (major, minor, patch int, pre string, ok bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "go")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, "", false
	}
	if !osvIsNumericIdent(parts[0]) || !osvIsNumericIdent(parts[1]) {
		return 0, 0, 0, "", false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, 0, "", false
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, 0, "", false
	}
	pat := 0
	if len(parts) == 3 {
		if !osvIsNumericIdent(parts[2]) {
			return 0, 0, 0, "", false
		}
		pat, err = strconv.Atoi(parts[2])
		if err != nil {
			return 0, 0, 0, "", false
		}
	}
	return maj, min, pat, pre, true
}

// compareSemver implements SemVer 2.0.0 precedence comparison, including
// numeric comparison of dot-separated prerelease identifiers (v1.0.0-rc.10 > v1.0.0-rc.2).
func compareSemver(a, b string) (int, bool) {
	aMaj, aMin, aPat, aPre, okA := parseSemverTuple(a)
	bMaj, bMin, bPat, bPre, okB := parseSemverTuple(b)
	if !okA || !okB {
		return 0, false
	}
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1, true
		}
		return 1, true
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1, true
		}
		return 1, true
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1, true
		}
		return 1, true
	}
	switch {
	case aPre == bPre:
		return 0, true
	case aPre == "":
		return 1, true // release > prerelease
	case bPre == "":
		return -1, true
	}
	aIDs := strings.Split(aPre, ".")
	bIDs := strings.Split(bPre, ".")
	for i := 0; i < len(aIDs) && i < len(bIDs); i++ {
		ai, bi := aIDs[i], bIDs[i]
		if ai == bi {
			continue
		}
		aNum := osvIsNumericIdent(ai)
		bNum := osvIsNumericIdent(bi)
		switch {
		case aNum && bNum:
			if c := dpkgCompareDecimal(ai, bi); c != 0 {
				return c, true
			}
		case aNum && !bNum:
			return -1, true // SemVer 2.0.0 §11.4.3: numeric < non-numeric
		case !aNum && bNum:
			return 1, true
		default:
			if ai < bi {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case len(aIDs) < len(bIDs):
		return -1, true
	case len(aIDs) > len(bIDs):
		return 1, true
	default:
		return 0, true
	}
}

func firstFixedInAffected(aff osvAffected, pkgVersion string) string {
	return vulnFirstFixedInAffected(aff, pkgVersion, aff.Package.Ecosystem)
}

func vulnFirstFixedInAffected(aff osvAffected, pkgVersion, hostEco string) string {
	pkgVer := strings.TrimSpace(pkgVersion)
	effEco := strings.TrimSpace(aff.Package.Ecosystem)
	if effEco == "" {
		effEco = strings.TrimSpace(hostEco)
	}
	for _, r := range aff.Ranges {
		rType := strings.ToUpper(strings.TrimSpace(r.Type))
		if rType == "GIT" {
			continue
		}
		isSemver := rType == "SEMVER" || (rType == "" && strings.EqualFold(effEco, "Go"))
		if isSemver && pkgVer != "" {
			normPkg := vulnNormalizeGoVersion(pkgVer)
			if _, _, _, _, ok := parseSemverTuple(normPkg); ok {
				curIntro := ""
				inOpenRange := false
				bestFix := ""
				for _, ev := range r.Events {
					if intro := strings.TrimSpace(ev.Introduced); intro != "" {
						curIntro = intro
						inOpenRange = true
						continue
					}
					if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
						normFixed := vulnNormalizeGoVersion(fixed)
						introOK := curIntro == "" || curIntro == "0"
						if !introOK {
							if cmp, ok := compareSemver(normPkg, vulnNormalizeGoVersion(curIntro)); ok && cmp >= 0 {
								introOK = true
							}
						}
						if introOK {
							if cmp, ok := compareSemver(normPkg, normFixed); ok && cmp < 0 {
								if bestFix == "" {
									bestFix = fixed
								} else if cmp2, ok2 := compareSemver(normFixed, vulnNormalizeGoVersion(bestFix)); ok2 && cmp2 < 0 {
									bestFix = fixed
								}
							}
						}
						curIntro = ""
						inOpenRange = false
						continue
					}
					if last := strings.TrimSpace(ev.LastAffected); last != "" {
						curIntro = ""
						inOpenRange = false
					}
				}
				if bestFix != "" {
					return bestFix
				}
				if inOpenRange {
					// Current branch is affected with no fixed event yet (do not borrow another branch's fix).
					continue
				}
				continue
			}
		}

		// Evaluate ECOSYSTEM ranges (and any range carrying an ecosystem or introduced event)
		// against pkgVersion so fixed <= pkgVersion is never returned as PatchAvailable.
		hasIntro := false
		for _, ev := range r.Events {
			if strings.TrimSpace(ev.Introduced) != "" {
				hasIntro = true
				break
			}
		}
		isEcoRange := rType == "ECOSYSTEM" || (rType == "" && (strings.TrimSpace(aff.Package.Ecosystem) != "" || hasIntro))
		if isEcoRange && pkgVer != "" {
			curIntro := ""
			bestFix := ""
			for _, ev := range r.Events {
				if intro := strings.TrimSpace(ev.Introduced); intro != "" {
					curIntro = intro
					continue
				}
				if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
					introOK := curIntro == "" || curIntro == "0"
					if !introOK {
						if vulnCompareEcosystemVersion(effEco, pkgVer, curIntro) >= 0 {
							introOK = true
						}
					}
					if introOK && vulnCompareEcosystemVersion(effEco, pkgVer, fixed) < 0 {
						if bestFix == "" || vulnCompareEcosystemVersion(effEco, fixed, bestFix) < 0 {
							bestFix = fixed
						}
					}
					curIntro = ""
					continue
				}
				if last := strings.TrimSpace(ev.LastAffected); last != "" {
					curIntro = ""
				}
			}
			if bestFix != "" {
				return bestFix
			}
			continue
		}

		for _, ev := range r.Events {
			if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
				return fixed
			}
		}
	}
	return ""
}

func affectedMatchesBinary(aff osvAffected, pkgName string) bool {
	for _, b := range aff.EcosystemSpecific.Binaries {
		if strings.EqualFold(strings.TrimSpace(b.BinaryName), pkgName) {
			return true
		}
	}
	return false
}

func extractOSVPatchVersion(v osvVuln, pkg PackageRef) string {
	hasScoped := false
	for _, aff := range v.Affected {
		if strings.TrimSpace(aff.Package.Name) != "" || strings.TrimSpace(aff.Package.Ecosystem) != "" {
			hasScoped = true
			break
		}
	}
	pkgName := strings.TrimSpace(pkg.Name)
	hostEco := vulnPkgEffectiveEcosystem(pkg)
	if !hasScoped {
		for _, aff := range v.Affected {
			if fixed := vulnFirstFixedInAffected(aff, pkg.Version, hostEco); fixed != "" {
				return fixed
			}
		}
		return ""
	}

	// Pass 1: exact package name + exact ecosystem match.
	for _, aff := range v.Affected {
		affName := strings.TrimSpace(aff.Package.Name)
		affEco := strings.TrimSpace(aff.Package.Ecosystem)
		if affName == "" && affEco == "" {
			continue
		}
		if affName != "" && !strings.EqualFold(affName, pkgName) {
			continue
		}
		if affEco != "" && !strings.EqualFold(affEco, hostEco) {
			continue
		}
		if fixed := vulnFirstFixedInAffected(aff, pkg.Version, hostEco); fixed != "" {
			return fixed
		}
	}

	// Pass 2: exact package name + release-compatible ecosystem match (e.g. Ubuntu:20.04 <-> Ubuntu:20.04:LTS, Ubuntu:Pro).
	for _, aff := range v.Affected {
		affName := strings.TrimSpace(aff.Package.Name)
		affEco := strings.TrimSpace(aff.Package.Ecosystem)
		if affName == "" && affEco == "" {
			continue
		}
		if affName != "" && !strings.EqualFold(affName, pkgName) {
			continue
		}
		if !osvEcosystemMatches(affEco, hostEco) {
			continue
		}
		if fixed := vulnFirstFixedInAffected(aff, pkg.Version, hostEco); fixed != "" {
			return fixed
		}
	}

	// Pass 3: Ubuntu/Debian binary package listed in ecosystem_specific.binaries + matching ecosystem.
	for _, aff := range v.Affected {
		if !osvEcosystemMatches(aff.Package.Ecosystem, hostEco) {
			continue
		}
		if affectedMatchesBinary(aff, pkgName) {
			if fixed := vulnFirstFixedInAffected(aff, pkg.Version, hostEco); fixed != "" {
				return fixed
			}
		}
	}

	return ""
}

// normalizeCVEID strips distro prefixes such as "UBUNTU-" or "DEBIAN-" from CVE identifiers.
func normalizeCVEID(raw string) string {
	up := strings.ToUpper(strings.TrimSpace(raw))
	for _, pref := range []string{"UBUNTU-", "DEBIAN-"} {
		if strings.HasPrefix(up, pref+"CVE-") {
			return strings.TrimPrefix(up, pref)
		}
	}
	return up
}

// vulnSelectCanonicalCVE chooses the canonical CVE/advisory ID and KEV status for an OSV
// record: preserves an existing CVE-* ID (unless another alias is in CISA KEV), prefers a
// KEV CVE alias when multiple aliases exist, and never blindly overwrites with the last alias.
func vulnSelectCanonicalCVE(v osvVuln, kevSet map[string]struct{}) (cve string, isKEV bool) {
	base := normalizeCVEID(v.ID)
	if base == "" {
		base = strings.TrimSpace(v.ID)
	}
	baseIsKEV := false
	if _, ok := kevSet[base]; ok {
		baseIsKEV = true
	}
	if _, ok := kevSet[strings.ToUpper(strings.TrimSpace(v.ID))]; ok {
		baseIsKEV = true
	}

	anyKEV := baseIsKEV
	var firstAliasCVE, firstKEVAliasCVE string
	for _, a := range v.Aliases {
		norm := normalizeCVEID(a)
		if norm == "" {
			continue
		}
		_, inKEV := kevSet[norm]
		if inKEV {
			anyKEV = true
		}
		if strings.HasPrefix(norm, "CVE-") {
			if firstAliasCVE == "" {
				firstAliasCVE = norm
			}
			if inKEV && firstKEVAliasCVE == "" {
				firstKEVAliasCVE = norm
			}
		}
	}

	var upstreamCVEs []string
	var firstKEVUpstreamCVE string
	for _, u := range v.Upstream {
		norm := normalizeCVEID(u)
		if norm == "" {
			continue
		}
		_, inKEV := kevSet[norm]
		if inKEV {
			anyKEV = true
		}
		if strings.HasPrefix(norm, "CVE-") {
			upstreamCVEs = append(upstreamCVEs, norm)
			if inKEV && firstKEVUpstreamCVE == "" {
				firstKEVUpstreamCVE = norm
			}
		}
	}

	if strings.HasPrefix(base, "CVE-") {
		switch {
		case baseIsKEV:
			cve = base
		case firstKEVAliasCVE != "":
			cve = firstKEVAliasCVE
		case firstKEVUpstreamCVE != "":
			cve = firstKEVUpstreamCVE
		default:
			cve = base
		}
	} else {
		switch {
		case firstKEVAliasCVE != "":
			cve = firstKEVAliasCVE
		case firstAliasCVE != "":
			cve = firstAliasCVE
		case firstKEVUpstreamCVE != "":
			cve = firstKEVUpstreamCVE
		case len(upstreamCVEs) == 1:
			cve = upstreamCVEs[0]
		default:
			cve = base
		}
	}
	return cve, anyKEV
}

func postOSVBatch(ctx context.Context, client *http.Client, endpoint string, queries []osvQueryItem) (osvBatchResp, error) {
	bodyBytes, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return osvBatchResp{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return osvBatchResp{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return osvBatchResp{}, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return osvBatchResp{}, fmt.Errorf("OSV querybatch status %d", resp.StatusCode)
	}
	var parsed osvBatchResp
	decErr := json.NewDecoder(io.LimitReader(resp.Body, osvMaxBatchBodyBytes)).Decode(&parsed)
	_ = resp.Body.Close()
	if decErr != nil {
		return osvBatchResp{}, decErr
	}
	return parsed, nil
}

// QueryOSVBatch queries OSV.dev querybatch in chunks of 500, follows next_page_token pagination,
// enriches {id, modified} stubs via bounded GET /v1/vulns/<id> calls, and annotates CISA KEV status.
func (c *VulnsCollector) QueryOSVBatch(ctx context.Context, pkgs []PackageRef, kevSet map[string]struct{}) ([]core.VulnFinding, error) {
	findings, partial, err := c.queryOSVBatchInternal(ctx, pkgs, kevSet)
	c.mu.Lock()
	c.lastQueryPartial = partial
	c.mu.Unlock()
	return findings, err
}

func (c *VulnsCollector) queryOSVBatchInternal(ctx context.Context, pkgs []PackageRef, kevSet map[string]struct{}) ([]core.VulnFinding, bool, error) {
	c.mu.RLock()
	endpoint := c.osvURL
	client := c.httpClient
	c.mu.RUnlock()

	if len(pkgs) == 0 {
		return nil, false, nil
	}

	partial := false
	var batches []osvBatchResp
	for start := 0; start < len(pkgs); start += osvBatchChunkSize {
		end := start + osvBatchChunkSize
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[start:end]
		queries := make([]osvQueryItem, len(chunk))
		for i, p := range chunk {
			queries[i].Version = p.Version
			queries[i].Package.Name = p.Name
			queries[i].Package.Ecosystem = vulnPkgEffectiveEcosystem(p)
		}
		parsed, err := postOSVBatch(ctx, client, endpoint, queries)
		if err != nil {
			return nil, true, err
		}
		if len(parsed.Results) != len(chunk) {
			partial = true
		}

		// Follow per-query next_page_token pagination (bounded by maxOSVBatchPages).
		seenIDs := make([]map[string]struct{}, len(parsed.Results))
		for i := range parsed.Results {
			if len(parsed.Results[i].Vulns) > 0 {
				m := make(map[string]struct{}, len(parsed.Results[i].Vulns))
				for _, v := range parsed.Results[i].Vulns {
					if v.ID != "" {
						m[v.ID] = struct{}{}
					}
				}
				seenIDs[i] = m
			}
		}
		for page := 1; page < maxOSVBatchPages; page++ {
			var nextIndices []int
			var nextQueries []osvQueryItem
			for i := 0; i < len(parsed.Results) && i < len(chunk); i++ {
				tok := strings.TrimSpace(parsed.Results[i].NextPageToken)
				if tok == "" {
					continue
				}
				q := queries[i]
				q.PageToken = tok
				nextIndices = append(nextIndices, i)
				nextQueries = append(nextQueries, q)
			}
			if len(nextQueries) == 0 {
				break
			}
			nextResp, err := postOSVBatch(ctx, client, endpoint, nextQueries)
			if err != nil {
				partial = true
				break // keep already-fetched pages on transient pagination error, but mark partial
			}
			if len(nextResp.Results) != len(nextQueries) {
				partial = true
			}
			for j, origIdx := range nextIndices {
				if j >= len(nextResp.Results) {
					parsed.Results[origIdx].NextPageToken = ""
					continue
				}
				sub := nextResp.Results[j]
				if seenIDs[origIdx] == nil {
					seenIDs[origIdx] = make(map[string]struct{}, len(sub.Vulns))
				}
				for _, v := range sub.Vulns {
					if v.ID != "" {
						if _, dup := seenIDs[origIdx][v.ID]; dup {
							continue
						}
						seenIDs[origIdx][v.ID] = struct{}{}
					}
					parsed.Results[origIdx].Vulns = append(parsed.Results[origIdx].Vulns, v)
				}
				parsed.Results[origIdx].NextPageToken = sub.NextPageToken
			}
		}
		// If any query still has an unconsumed NextPageToken after maxOSVBatchPages, mark partial.
		for i := 0; i < len(parsed.Results) && i < len(chunk); i++ {
			if strings.TrimSpace(parsed.Results[i].NextPageToken) != "" {
				partial = true
				break
			}
		}

		batches = append(batches, parsed)
	}

	// Real OSV.dev querybatch returns {id, modified} stubs; fetch full advisory details
	// gracefully (leaving full mock querybatch responses untouched).
	if c.enrichOSVStubs(ctx, client, endpoint, pkgs, batches, kevSet) {
		partial = true
	}

	now := time.Now().UTC()
	var findings []core.VulnFinding
	for bi, parsed := range batches {
		baseIdx := bi * osvBatchChunkSize
		for i, res := range parsed.Results {
			pkgIdx := baseIdx + i
			if pkgIdx >= len(pkgs) {
				break
			}
			p := pkgs[pkgIdx]
			for _, v := range res.Vulns {
				if strings.TrimSpace(v.Withdrawn) != "" {
					continue
				}
				if isNonLinuxOnlyGoAdvisory(v, p) {
					continue
				}
				cve, isKEV := vulnSelectCanonicalCVE(v, kevSet)
				if v.isStub() && !isKEV && !p.Exposed && strings.TrimSpace(p.Service) == "" {
					continue
				}
				patchVer := extractOSVPatchVersion(v, p)
				summary := v.Summary
				if summary == "" {
					summary = v.Details
				}
				summary = vulnTruncateUTF8(summary, vulnMaxSummaryBytes)
				cvss := parseOSVCVSSForPkg(v, p, isKEV)
				findings = append(findings, core.VulnFinding{
					ID:             fmt.Sprintf("%s:%s:%s@%s", c.nodeID, cve, p.Name, p.Version),
					NodeID:         c.nodeID,
					CVE:            cve,
					KEV:            isKEV,
					CVSS:           cvss,
					Pkg:            p.Name,
					Version:        p.Version,
					Ecosystem:      p.Ecosystem,
					Service:        p.Service,
					Exposed:        p.Exposed,
					PatchAvailable: patchVer != "",
					PatchVersion:   patchVer,
					Summary:        summary,
					Status:         core.VulnStatusOpen,
					DetectedAt:     now,
					UpdatedAt:      now,
				})
			}
		}
	}
	return filterAndDeduplicateVulns(findings), partial, nil
}

// isNonLinuxOnlyGoAdvisory reports whether a Go OSV advisory applies strictly to
// non-Linux platforms (e.g. GOOS=windows or darwin only) and should be skipped on Linux hosts.
func isNonLinuxOnlyGoAdvisory(v osvVuln, pkg PackageRef) bool {
	if !strings.EqualFold(strings.TrimSpace(pkg.Ecosystem), "Go") {
		return false
	}
	pkgName := strings.ToLower(strings.TrimSpace(pkg.Name))
	var matched []osvAffected
	for _, aff := range v.Affected {
		if strings.EqualFold(strings.TrimSpace(aff.Package.Name), pkgName) {
			matched = append(matched, aff)
		}
	}
	if len(matched) == 0 {
		matched = v.Affected
	}
	totalImports := 0
	allNonLinux := true
	for _, aff := range matched {
		for _, imp := range aff.EcosystemSpecific.Imports {
			totalImports++
			if len(imp.GOOS) == 0 {
				// Empty GOOS means OS-independent (applies to Linux too).
				allNonLinux = false
				break
			}
			for _, osName := range imp.GOOS {
				if strings.EqualFold(strings.TrimSpace(osName), "linux") {
					allNonLinux = false
					break
				}
			}
			if !allNonLinux {
				break
			}
		}
		if !allNonLinux {
			break
		}
	}
	if totalImports > 0 {
		return allNonLinux
	}
	// Textual fallback for summaries explicitly scoped to Windows only.
	lower := strings.ToLower(v.Summary + " " + v.Details)
	if (strings.Contains(lower, "windows-only") || strings.Contains(lower, "windows only") ||
		strings.Contains(lower, "only affects windows") || strings.Contains(lower, "on windows")) &&
		!strings.Contains(lower, "linux") && !strings.Contains(lower, "unix") && !strings.Contains(lower, "posix") {
		return true
	}
	return false
}

func isDistroUmbrellaAdvisory(cve string) bool {
	up := strings.ToUpper(strings.TrimSpace(cve))
	return strings.HasPrefix(up, "USN-") ||
		strings.HasPrefix(up, "DSA-") ||
		strings.HasPrefix(up, "DLA-") ||
		strings.HasPrefix(up, "ELA-")
}

func mergeServiceNames(a, b string) string {
	var out []string
	seen := make(map[string]struct{})
	addList := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			key := strings.ToLower(p)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, p)
		}
	}
	addList(a)
	addList(b)
	return strings.Join(out, ",")
}

func dpkgCompareDecimal(a, b string) int {
	sa := strings.TrimLeft(a, "0")
	sb := strings.TrimLeft(b, "0")
	if len(sa) != len(sb) {
		if len(sa) < len(sb) {
			return -1
		}
		return 1
	}
	if sa < sb {
		return -1
	}
	if sa > sb {
		return 1
	}
	return 0
}

func dpkgSplitEpoch(v string) (string, string) {
	if idx := strings.IndexByte(v, ':'); idx > 0 && osvIsNumericIdent(v[:idx]) {
		return v[:idx], v[idx+1:]
	}
	return "0", v
}

// dpkgCharOrder implements Debian Policy §5.6.12 character sorting:
// '~' (-1) < end-of-string (0) < letters ('A'..'Z', 'a'..'z') < non-letters (byte + 256).
func dpkgCharOrder(c byte) int {
	if c == '~' {
		return -1
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return int(c)
	}
	return int(c) + 256
}

// dpkgCompareVerRev implements dpkg's exact verrevcmp algorithm.
func dpkgCompareVerRev(a, b string) int {
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Compare non-digit runs using dpkgCharOrder ('~' < end < letters < non-letters).
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			oa, ob := 0, 0
			if ia < len(a) && !isDigit(a[ia]) {
				oa = dpkgCharOrder(a[ia])
				ia++
			}
			if ib < len(b) && !isDigit(b[ib]) {
				ob = dpkgCharOrder(b[ib])
				ib++
			}
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
		}
		// Compare digit runs numerically (ignoring leading zeros).
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		firstDiff := 0
		for ia < len(a) && isDigit(a[ia]) && ib < len(b) && isDigit(b[ib]) {
			if firstDiff == 0 && a[ia] != b[ib] {
				if a[ia] < b[ib] {
					firstDiff = -1
				} else {
					firstDiff = 1
				}
			}
			ia++
			ib++
		}
		if ia < len(a) && isDigit(a[ia]) {
			return 1
		}
		if ib < len(b) && isDigit(b[ib]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

// dpkgCompareVersion implements true Debian dpkg [epoch:]upstream[-debian] comparison.
func dpkgCompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, restA := dpkgSplitEpoch(a)
	epB, restB := dpkgSplitEpoch(b)
	if c := dpkgCompareDecimal(epA, epB); c != 0 {
		return c
	}
	splitRev := func(s string) (string, string) {
		if idx := strings.LastIndexByte(s, '-'); idx >= 0 {
			return s[:idx], s[idx+1:]
		}
		return s, ""
	}
	upA, revA := splitRev(restA)
	upB, revB := splitRev(restB)
	if c := dpkgCompareVerRev(upA, upB); c != 0 {
		return c
	}
	return dpkgCompareVerRev(revA, revB)
}

// rpmCompareSegment implements RPM's exact rpmvercmp algorithm ('~' < end < '^' < segments,
// numeric segments > alpha segments).
func rpmCompareSegment(a, b string) int {
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	isAlpha := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
	isAlnum := func(c byte) bool { return isDigit(c) || isAlpha(c) }

	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && !isAlnum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < len(b) && !isAlnum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}
		// '~' sorts before everything, including end-of-string.
		if (ia < len(a) && a[ia] == '~') || (ib < len(b) && b[ib] == '~') {
			if ia >= len(a) || a[ia] != '~' {
				return 1
			}
			if ib >= len(b) || b[ib] != '~' {
				return -1
			}
			ia++
			ib++
			continue
		}
		// '^' sorts after end-of-string, before any non-caret segment.
		if (ia < len(a) && a[ia] == '^') || (ib < len(b) && b[ib] == '^') {
			if ia >= len(a) {
				return -1
			}
			if ib >= len(b) {
				return 1
			}
			if a[ia] != '^' {
				return 1
			}
			if b[ib] != '^' {
				return -1
			}
			ia++
			ib++
			continue
		}
		if ia >= len(a) || ib >= len(b) {
			break
		}
		da := isDigit(a[ia])
		db := isDigit(b[ib])
		if da != db {
			if da {
				return 1 // numeric > alpha in RPM
			}
			return -1
		}
		if da {
			ja, jb := ia, ib
			for ja < len(a) && isDigit(a[ja]) {
				ja++
			}
			for jb < len(b) && isDigit(b[jb]) {
				jb++
			}
			if c := dpkgCompareDecimal(a[ia:ja], b[ib:jb]); c != 0 {
				return c
			}
			ia, ib = ja, jb
		} else {
			ja, jb := ia, ib
			for ja < len(a) && isAlpha(a[ja]) {
				ja++
			}
			for jb < len(b) && isAlpha(b[jb]) {
				jb++
			}
			if a[ia:ja] != b[ib:jb] {
				if a[ia:ja] < b[ib:jb] {
					return -1
				}
				return 1
			}
			ia, ib = ja, jb
		}
	}
	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		return -1
	}
	return 1
}

// rpmCompareVersion compares RPM [epoch:]version[-release] strings.
func rpmCompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, restA := dpkgSplitEpoch(a)
	epB, restB := dpkgSplitEpoch(b)
	if c := dpkgCompareDecimal(epA, epB); c != 0 {
		return c
	}
	splitRel := func(s string) (string, string) {
		if idx := strings.LastIndexByte(s, '-'); idx >= 0 {
			return s[:idx], s[idx+1:]
		}
		return s, ""
	}
	verA, relA := splitRel(restA)
	verB, relB := splitRel(restB)
	if c := rpmCompareSegment(verA, verB); c != 0 {
		return c
	}
	return rpmCompareSegment(relA, relB)
}

func apkSuffixRank(tag string) (int, bool) {
	switch strings.ToLower(tag) {
	case "alpha":
		return -4, true
	case "beta":
		return -3, true
	case "pre":
		return -2, true
	case "rc":
		return -1, true
	case "cvs":
		return 1, true
	case "svn":
		return 2, true
	case "git":
		return 3, true
	case "hg":
		return 4, true
	case "p":
		return 5, true
	default:
		return 0, false
	}
}

// apkCompareVersion compares Alpine APK versions (<ver>[_<suffix><num>]-r<rev>).
func apkCompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	splitRev := func(v string) (string, string) {
		if idx := strings.LastIndex(v, "-r"); idx > 0 && osvIsNumericIdent(v[idx+2:]) {
			return v[:idx], v[idx+2:]
		}
		return v, "0"
	}
	splitPre := func(v string) (base string, rank int, num string) {
		if idx := strings.IndexByte(v, '_'); idx > 0 {
			rest := v[idx+1:]
			i := 0
			for i < len(rest) && ((rest[i] >= 'a' && rest[i] <= 'z') || (rest[i] >= 'A' && rest[i] <= 'Z')) {
				i++
			}
			if r, ok := apkSuffixRank(rest[:i]); ok {
				return v[:idx], r, rest[i:]
			}
		}
		return v, 0, ""
	}
	va, ra := splitRev(a)
	vb, rb := splitRev(b)
	ba, rankA, numA := splitPre(va)
	bb, rankB, numB := splitPre(vb)
	if c := dpkgCompareVerRev(ba, bb); c != 0 {
		return c
	}
	if rankA != rankB {
		if rankA < rankB {
			return -1
		}
		return 1
	}
	if numA != numB {
		if c := dpkgCompareVerRev(numA, numB); c != 0 {
			return c
		}
	}
	return dpkgCompareDecimal(ra, rb)
}

// vulnCompareEcosystemVersion dispatches version comparison by ecosystem:
// SemVer 2.0 strictly for Go, RPM EVR for RPM distros, APK for Alpine, and dpkg for Debian/Ubuntu/default.
func vulnCompareEcosystemVersion(ecosystem, a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	switch {
	case eco == "go":
		if cmp, ok := compareSemver(vulnNormalizeGoVersion(a), vulnNormalizeGoVersion(b)); ok {
			return cmp
		}
		return dpkgCompareVersion(a, b)
	case strings.HasPrefix(eco, "red hat") || strings.HasPrefix(eco, "rhel") ||
		strings.HasPrefix(eco, "rocky") || strings.HasPrefix(eco, "alma") ||
		strings.HasPrefix(eco, "fedora") || strings.HasPrefix(eco, "amazon") ||
		strings.HasPrefix(eco, "oracle") || strings.HasPrefix(eco, "opensuse") ||
		strings.HasPrefix(eco, "suse") || strings.HasPrefix(eco, "centos"):
		return rpmCompareVersion(a, b)
	case strings.HasPrefix(eco, "alpine"):
		return apkCompareVersion(a, b)
	default:
		return dpkgCompareVersion(a, b)
	}
}

// comparePkgVersion compares package versions so older/lower versions sort first (-1),
// using true Debian dpkg version ordering (handling epochs, '~' backports, '+deb'/'+' suffixes,
// and numeric runs without SemVer '+' truncation or lexicographic prerelease bugs).
func comparePkgVersion(a, b string) int {
	return dpkgCompareVersion(a, b)
}

// filterAndDeduplicateVulns drops redundant zero-CVSS non-KEV distro umbrella advisories
// (USN-*/DSA-*) when individual CVE-* rows exist for the same (pkg, ecosystem), and
// deduplicates findings per (nodeID, cve, pkg) keeping the oldest/worst version while
// preserving merged service/binary attribution.
func filterAndDeduplicateVulns(findings []core.VulnFinding) []core.VulnFinding {
	if len(findings) == 0 {
		return findings
	}
	hasIndividualCVE := make(map[string]bool)
	for _, f := range findings {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(f.CVE)), "CVE-") {
			k := strings.ToLower(strings.TrimSpace(f.Ecosystem)) + "|" + strings.ToLower(strings.TrimSpace(f.Pkg))
			hasIndividualCVE[k] = true
		}
	}

	type dedupKey struct {
		nodeID string
		cve    string
		pkg    string
	}
	idxByKey := make(map[dedupKey]int, len(findings))
	out := make([]core.VulnFinding, 0, len(findings))

	for _, f := range findings {
		if isDistroUmbrellaAdvisory(f.CVE) && f.CVSS <= 0 && !f.KEV {
			k := strings.ToLower(strings.TrimSpace(f.Ecosystem)) + "|" + strings.ToLower(strings.TrimSpace(f.Pkg))
			if hasIndividualCVE[k] {
				continue
			}
		}

		dk := dedupKey{
			nodeID: f.NodeID,
			cve:    strings.ToUpper(strings.TrimSpace(f.CVE)),
			pkg:    strings.ToLower(strings.TrimSpace(f.Pkg)),
		}
		if idx, dup := idxByKey[dk]; dup {
			cur := &out[idx]
			if vulnCompareEcosystemVersion(f.Ecosystem, f.Version, cur.Version) < 0 {
				cur.Version = f.Version
				cur.ID = fmt.Sprintf("%s:%s:%s@%s", cur.NodeID, cur.CVE, cur.Pkg, cur.Version)
				if f.PatchAvailable && f.PatchVersion != "" {
					cur.PatchAvailable = true
					cur.PatchVersion = f.PatchVersion
				}
			} else if f.PatchAvailable && !cur.PatchAvailable {
				cur.PatchAvailable = true
				cur.PatchVersion = f.PatchVersion
			}
			cur.KEV = cur.KEV || f.KEV
			cur.Exposed = cur.Exposed || f.Exposed
			if f.CVSS > cur.CVSS {
				cur.CVSS = f.CVSS
			}
			if cur.Summary == "" && f.Summary != "" {
				cur.Summary = f.Summary
			}
			cur.Service = mergeServiceNames(cur.Service, f.Service)
			continue
		}
		idxByKey[dk] = len(out)
		out = append(out, f)
	}
	return out
}

// CheckPackagePatch inspects whether apt/apk/dnf/yum has an upgrade candidate for pkgName.
func CheckPackagePatch(ctx context.Context, pkgName string) (string, error) {
	pkgName = strings.TrimSpace(pkgName)
	if pkgName == "" || strings.HasPrefix(pkgName, "-") {
		return "", fmt.Errorf("invalid package name %q", pkgName)
	}
	if _, err := exec.LookPath("apt-cache"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := exec.CommandContext(cmdCtx, "apt-cache", "policy", "--", pkgName).CombinedOutput()
		cancel()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	if _, err := exec.LookPath("apk"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := exec.CommandContext(cmdCtx, "apk", "policy", pkgName).CombinedOutput()
		cancel()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	for _, bin := range []string{"dnf", "yum"} {
		if _, err := exec.LookPath(bin); err == nil {
			cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
			out, _ := exec.CommandContext(cmdCtx, bin, "list", "--showduplicates", "--", pkgName).CombinedOutput()
			cancel()
			if len(out) > 0 {
				return strings.TrimSpace(string(out)), nil
			}
		}
	}
	return "no supported package manager (apt-cache/apk/dnf/yum) available", nil
}

func (c *VulnsCollector) saveCache(findings []core.VulnFinding) {
	if c.cachePath == "" {
		return
	}
	data, err := json.Marshal(findings)
	if err == nil {
		_ = vulnWriteFileAtomic(c.cachePath, data, 0o600)
	}
}

func (c *VulnsCollector) loadCache() []core.VulnFinding {
	if c.cachePath == "" {
		return nil
	}
	data, err := os.ReadFile(c.cachePath)
	if err != nil {
		return nil
	}
	var findings []core.VulnFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil
	}
	return findings
}
