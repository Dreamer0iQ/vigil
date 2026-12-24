package collector

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

const (
	defaultOSVBatchURL   = "https://api.osv.dev/v1/querybatch"
	defaultCISAKEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	maxInventoryPackages = 3000
	osvBatchChunkSize    = 500
	maxVulnDetailFetch   = 250
	maxVulnCacheEntries  = 1000
	vulnDetailConc       = 6
	maxProcMapsBytes     = 2 << 20
	maxOSVBatchPages     = 5
)

var reAPKPackage = regexp.MustCompile(`^(.+)-([0-9][^\s-]*-r[0-9]+)$`)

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
	mu            sync.RWMutex
	nodeID        string
	interval      time.Duration
	cachePath     string
	procRoot      string
	osvURL        string
	kevURL        string
	osReleasePath string
	httpClient    *http.Client
	portsFn       func() []core.PortExposure
	inventoryFn   func(ctx context.Context) []PackageRef
	latest        []core.VulnFinding
	generation    uint64
	kevSet        map[string]struct{}
	vulnCache     map[string]osvVuln
}

var _ core.Collector = (*VulnsCollector)(nil)

// NewVulnsCollector creates a VulnsCollector querying OSV.dev batch and CISA KEV.
func NewVulnsCollector(nodeID string, interval time.Duration, cachePath string) *VulnsCollector {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	return &VulnsCollector{
		nodeID:        nodeID,
		interval:      interval,
		cachePath:     cachePath,
		procRoot:      "/proc",
		osvURL:        defaultOSVBatchURL,
		kevURL:        defaultCISAKEVURL,
		osReleasePath: "/etc/os-release",
		httpClient:    &http.Client{Timeout: 20 * time.Second},
		kevSet:        make(map[string]struct{}),
		vulnCache:     make(map[string]osvVuln),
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
		return nil, nil
	}

	kevSet, kevErr := c.FetchCISAKEV(ctx)
	if kevErr != nil || len(kevSet) == 0 {
		c.mu.RLock()
		if len(c.kevSet) > 0 {
			kevSet = c.kevSet
		}
		c.mu.RUnlock()
	}
	findings, err := c.QueryOSVBatch(ctx, pkgs, kevSet)
	if err != nil {
		// Fall back to cached findings if offline.
		if cached := c.loadCache(); len(cached) > 0 {
			c.mu.Lock()
			c.latest = cached
			c.generation++
			c.vulnCache = make(map[string]osvVuln)
			c.mu.Unlock()
			return nil, nil
		}
		c.mu.Lock()
		c.vulnCache = make(map[string]osvVuln)
		c.mu.Unlock()
		return nil, err
	}

	c.mu.Lock()
	c.latest = findings
	c.generation++
	if len(kevSet) > 0 {
		c.kevSet = kevSet
	}
	// Release detailed OSV advisory cache after each 6h scan to keep steady-state RSS low.
	c.vulnCache = make(map[string]osvVuln)
	c.mu.Unlock()

	c.saveCache(findings)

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
// (e.g. "Alpine:v3.20"), falling back to "Alpine" when VERSION_ID is absent.
func detectAlpineEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return "Alpine"
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "Alpine"
	}
	var id, verID string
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
		}
	}
	if id == "alpine" && verID != "" {
		parts := strings.Split(verID, ".")
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return "Alpine:v" + parts[0] + "." + parts[1]
		}
	}
	return "Alpine"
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
			},
			TS: now,
		})
	}
	return signals
}

// parseDPKGQueryOutput parses tab-separated output from:
// dpkg-query -W -f=${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n
// filtering to installed ("ii") packages, querying by source package/version for OSV.dev accuracy,
// and merging Exposure across binary packages that share a source package.
func parseDPKGQueryOutput(out []byte, detectedEco string, ports []core.PortExposure, add func(PackageRef)) {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	count := 0
	for scanner.Scan() && count < maxInventoryPackages {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) < 3 {
			continue
		}
		status := strings.TrimSpace(parts[0])
		if !strings.HasPrefix(status, "ii") {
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
		eco := detectedEco
		if eco == "" {
			if strings.Contains(strings.ToLower(qVer), "ubuntu") {
				eco = "Ubuntu"
			} else {
				eco = "Debian"
			}
		}
		svc, exposed := correlatePackageExposure(binName, ports)
		if !exposed && qName != binName {
			if s2, e2 := correlatePackageExposure(qName, ports); e2 {
				svc, exposed = s2, true
			}
		}
		add(PackageRef{Name: qName, Version: qVer, Ecosystem: eco, Service: svc, Exposed: exposed})
		count++
	}
}

// parseAPKInfoOutput parses `apk info -v` lines of the form `<name>-<ver>-r<rev>`.
func parseAPKInfoOutput(out []byte, alpineEco string, ports []core.PortExposure, add func(PackageRef)) {
	if alpineEco == "" {
		alpineEco = "Alpine"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	count := 0
	for scanner.Scan() && count < maxInventoryPackages {
		line := strings.TrimSpace(scanner.Text())
		m := reAPKPackage.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		pkgName, pkgVer := m[1], m[2]
		svc, exposed := correlatePackageExposure(pkgName, ports)
		add(PackageRef{Name: pkgName, Version: pkgVer, Ecosystem: alpineEco, Service: svc, Exposed: exposed})
		count++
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
// rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'
func parseRPMQueryOutput(out []byte, rpmEco string, ports []core.PortExposure, add func(PackageRef)) {
	if rpmEco == "" {
		rpmEco = "Red Hat"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	count := 0
	for scanner.Scan() && count < maxInventoryPackages {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) < 2 {
			continue
		}
		binName := strings.TrimSpace(parts[0])
		verRel := strings.TrimSpace(parts[1])
		if binName == "" || verRel == "" || binName == "gpg-pubkey" {
			continue
		}
		var srcName string
		if len(parts) >= 3 {
			srcName = extractRPMSourceName(parts[2], verRel)
		}
		svc, exposed := correlatePackageExposure(binName, ports)
		if !exposed && srcName != "" && srcName != binName {
			if s2, e2 := correlatePackageExposure(srcName, ports); e2 {
				svc, exposed = s2, true
			}
		}
		add(PackageRef{Name: binName, Version: verRel, Ecosystem: rpmEco, Service: svc, Exposed: exposed})
		count++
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
		return []string{"glibc", "libc"}
	case strings.HasPrefix(lower, "ld-musl"):
		return []string{"musl"}
	case strings.HasPrefix(lower, "libcurl.so") || strings.HasPrefix(lower, "libcurl-"):
		return []string{"curl", "libcurl"}
	case strings.HasPrefix(lower, "libssh2.so"):
		return []string{"libssh2", "openssh", "libssh"}
	case strings.HasPrefix(lower, "libssh"):
		return []string{"openssh", "libssh"}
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
			if prev, exists := exposed[pkg]; !exists || (prev == "" && svc != "") {
				exposed[pkg] = svc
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
		if strings.HasPrefix(lowerPkg, libPkg) && len(lowerPkg) > len(libPkg) {
			next := lowerPkg[len(libPkg)]
			if next == '-' || next == '_' || next == '.' || (next >= '0' && next <= '9') {
				return svc, true
			}
		}
	}
	return "", false
}

// CollectInventory gathers dpkg/apk/rpm packages, loaded shared libraries from public listeners,
// and Go buildinfo from listening service binaries.
func (c *VulnsCollector) CollectInventory(ctx context.Context) []PackageRef {
	c.mu.RLock()
	portsFn := c.portsFn
	osReleasePath := c.osReleasePath
	procRoot := c.procRoot
	c.mu.RUnlock()
	if procRoot == "" {
		procRoot = "/proc"
	}

	var ports []core.PortExposure
	if portsFn != nil {
		ports = portsFn()
	}
	exposedLibs := collectExposedLibraries(procRoot, ports)

	var pkgs []PackageRef
	seenIdx := make(map[string]int)
	add := func(p PackageRef) {
		if p.Name == "" || p.Version == "" {
			return
		}
		if !p.Exposed && len(exposedLibs) > 0 {
			if svc, ok := matchExposedLibrary(p.Name, exposedLibs); ok {
				p.Exposed = true
				if p.Service == "" {
					p.Service = svc
				}
			}
		}
		key := p.Ecosystem + ":" + p.Name + "@" + p.Version
		if idx, ok := seenIdx[key]; ok {
			if p.Exposed && !pkgs[idx].Exposed {
				pkgs[idx].Exposed = true
				if p.Service != "" {
					pkgs[idx].Service = p.Service
				}
			} else if pkgs[idx].Service == "" && p.Service != "" {
				pkgs[idx].Service = p.Service
			}
			return
		}
		seenIdx[key] = len(pkgs)
		pkgs = append(pkgs, p)
	}

	// 1. Go debug/buildinfo from listening PIDs.
	for _, pe := range ports {
		if pe.PID <= 0 {
			continue
		}
		// Open /proc/<pid>/exe directly so replaced/deleted running binaries still reflect the live ELF.
		exePath := filepath.Join(procRoot, strconv.Itoa(pe.PID), "exe")
		refs, err := InspectGoBinary(exePath)
		if err != nil {
			continue
		}
		for _, r := range refs {
			r.Service = pe.ProcessName
			r.Exposed = pe.Public
			r.BinaryAge = pe.BinaryAgeDays
			add(r)
		}
	}

	// 2. Debian/Ubuntu packages (dpkg-query) - installed only ("ii"), keyed by source package for OSV.dev.
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		detectedEco := detectDPKGEcosystemVersioned(osReleasePath)
		out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n").Output()
		if err == nil {
			parseDPKGQueryOutput(out, detectedEco, ports, add)
		}
	}

	// 3. Alpine packages (apk) if present.
	if _, err := exec.LookPath("apk"); err == nil {
		alpineEco := detectAlpineEcosystem(osReleasePath)
		out, err := exec.CommandContext(ctx, "apk", "info", "-v").Output()
		if err == nil {
			parseAPKInfoOutput(out, alpineEco, ports, add)
		}
	}

	// 4. RPM-based distros (RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux, SUSE) if rpm is present.
	if _, err := exec.LookPath("rpm"); err == nil {
		rpmEco := detectRPMEcosystem(osReleasePath)
		out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n").Output()
		if err == nil {
			parseRPMQueryOutput(out, rpmEco, ports, add)
		}
	}

	return pkgs
}

var servicePackageAliases = map[string][]string{
	"nginx":    {"nginx"},
	"php":      {"php", "php-fpm"},
	"openssh":  {"sshd"},
	"sshd":     {"sshd"},
	"caddy":    {"caddy"},
	"postgres": {"postgres"},
	"redis":    {"redis-server", "redis"},
	"node":     {"node"},
	"python":   {"python", "uvicorn", "gunicorn"},
	"docker":   {"dockerd"},
	"apache":   {"apache2", "httpd"},
}

func packageMatchesProcName(lowerPkg, proc string) bool {
	if lowerPkg == "" || proc == "" {
		return false
	}
	if lowerPkg == proc {
		return true
	}
	// Require boundary or >=4 chars to avoid short dpkg name FPs (e.g. "ed" in "redis-server", "at" in "tomcat", "apr" in "haproxy", "dd" in "caddy").
	if len(proc) >= 4 && strings.HasPrefix(lowerPkg, proc) {
		if len(lowerPkg) == len(proc) {
			return true
		}
		next := lowerPkg[len(proc)]
		if next == '-' || next == '_' || next == '.' || (next >= '0' && next <= '9') {
			return true
		}
	}
	if len(lowerPkg) >= 4 {
		if strings.HasPrefix(proc, lowerPkg+"-") || strings.HasPrefix(proc, lowerPkg+"_") ||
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
		for pkgPrefix, procNames := range servicePackageAliases {
			if strings.HasPrefix(lowerPkg, pkgPrefix) {
				for _, pn := range procNames {
					if proc == pn || strings.Contains(proc, pn) {
						return pe.ProcessName, true
					}
				}
			}
		}
	}
	return "", false
}

func extractGoModuleRefs(info *debug.BuildInfo, ageDays float64) []PackageRef {
	var refs []PackageRef
	if info == nil {
		return nil
	}
	if info.GoVersion != "" {
		refs = append(refs, PackageRef{
			Name:      "stdlib",
			Version:   strings.TrimPrefix(info.GoVersion, "go"),
			Ecosystem: "Go",
			BinaryAge: ageDays,
		})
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
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		UbuntuPriority string `json:"ubuntu_priority"`
		Severity       string `json:"severity"`
		Urgency        string `json:"urgency"`
		Binaries       []struct {
			BinaryName    string `json:"binary_name"`
			BinaryVersion string `json:"binary_version"`
		} `json:"binaries"`
		Imports []struct {
			Path string   `json:"path"`
			GOOS []string `json:"goos"`
		} `json:"imports"`
	} `json:"ecosystem_specific"`
	DatabaseSpecific struct {
		UbuntuPriority string `json:"ubuntu_priority"`
		Severity       string `json:"severity"`
	} `json:"database_specific"`
}

type osvVuln struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified,omitempty"`
	Withdrawn string   `json:"withdrawn,omitempty"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream,omitempty"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity       string `json:"severity"`
		UbuntuPriority string `json:"ubuntu_priority"`
	} `json:"database_specific"`
	EcosystemSpecific struct {
		Severity       string `json:"severity"`
		UbuntuPriority string `json:"ubuntu_priority"`
	} `json:"ecosystem_specific"`
	Affected []osvAffected `json:"affected"`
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

func compactOSVVuln(v osvVuln) osvVuln {
	if len(v.Details) > 512 {
		v.Details = v.Details[:512]
	}
	if len(v.Summary) > 512 {
		v.Summary = v.Summary[:512]
	}
	return v
}

func (c *VulnsCollector) fetchOSVVulnDetail(ctx context.Context, client *http.Client, baseURL, id, expectedModified string) (osvVuln, bool) {
	if id == "" || strings.Contains(id, "/") || strings.Contains(id, "..") {
		return osvVuln{}, false
	}
	c.mu.RLock()
	cached, ok := c.vulnCache[id]
	c.mu.RUnlock()
	if ok && (expectedModified == "" || cached.Modified == expectedModified) {
		return cached, true
	}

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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&detail); err != nil {
		return osvVuln{}, false
	}
	if detail.ID == "" {
		detail.ID = id
	}
	if detail.Modified == "" && expectedModified != "" {
		detail.Modified = expectedModified
	}
	detail = compactOSVVuln(detail)
	c.mu.Lock()
	if c.vulnCache == nil {
		c.vulnCache = make(map[string]osvVuln)
	}
	if len(c.vulnCache) >= maxVulnCacheEntries {
		evict := len(c.vulnCache) - maxVulnCacheEntries + 64
		for k := range c.vulnCache {
			if k == id {
				continue
			}
			delete(c.vulnCache, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	c.vulnCache[id] = detail
	c.mu.Unlock()
	return detail, true
}

func (c *VulnsCollector) enrichOSVStubs(ctx context.Context, client *http.Client, batchURL string, pkgs []PackageRef, batches []osvBatchResp, kevSet map[string]struct{}) {
	// Pass 1: hydrate fresh cache hits in-place BEFORE counting toward maxVulnDetailFetch.
	c.mu.RLock()
	for bi := range batches {
		for ri := range batches[bi].Results {
			for vi := range batches[bi].Results[ri].Vulns {
				v := batches[bi].Results[ri].Vulns[vi]
				if v.ID == "" || !v.isStub() {
					continue
				}
				if cached, ok := c.vulnCache[v.ID]; ok && (v.Modified == "" || cached.Modified == v.Modified) {
					batches[bi].Results[ri].Vulns[vi] = cached
				}
			}
		}
	}
	c.mu.RUnlock()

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
		return
	}

	baseURL := deriveOSVVulnBaseURL(batchURL)
	fetched := make(map[string]osvVuln, len(todo))
	var fmu sync.Mutex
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
				return
			}
			if d, ok := c.fetchOSVVulnDetail(ctx, client, baseURL, item.id, item.modified); ok {
				fmu.Lock()
				fetched[item.id] = d
				fmu.Unlock()
			}
		}()
	}
	wg.Wait()

	if len(fetched) == 0 {
		return
	}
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

	if hostEco := strings.TrimSpace(pkg.Ecosystem); hostEco != "" {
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
	if strings.HasPrefix(s, "ubuntu:") && !strings.Contains(s, ":pro:") && strings.HasSuffix(s, ":lts") {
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
	if (strings.Contains(a, ":pro:") || strings.Contains(a, "esm")) && !strings.Contains(h, ":pro:") {
		return false
	}
	return normalizeOSVEcosystem(a) == normalizeOSVEcosystem(h)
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
		pat, err = strconv.Atoi(parts[2])
		if err != nil {
			return 0, 0, 0, "", false
		}
	}
	return maj, min, pat, pre, true
}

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
	case aPre < bPre:
		return -1, true
	default:
		return 1, true
	}
}

func firstFixedInAffected(aff osvAffected, pkgVersion string) string {
	pkgVer := strings.TrimSpace(pkgVersion)
	for _, r := range aff.Ranges {
		isSemver := strings.EqualFold(strings.TrimSpace(r.Type), "SEMVER")
		if isSemver && pkgVer != "" {
			if _, _, _, _, ok := parseSemverTuple(pkgVer); ok {
				curIntro := ""
				inOpenRange := false
				for _, ev := range r.Events {
					if intro := strings.TrimSpace(ev.Introduced); intro != "" {
						curIntro = intro
						inOpenRange = true
						continue
					}
					if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
						introOK := curIntro == "" || curIntro == "0"
						if !introOK {
							if cmp, ok := compareSemver(pkgVer, curIntro); ok && cmp >= 0 {
								introOK = true
							}
						}
						if introOK {
							if cmp, ok := compareSemver(pkgVer, fixed); ok && cmp < 0 {
								return fixed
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
				if inOpenRange {
					// Current branch is affected with no fixed event yet (do not borrow another branch's fix).
					continue
				}
				continue
			}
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
	if !hasScoped {
		for _, aff := range v.Affected {
			if fixed := firstFixedInAffected(aff, pkg.Version); fixed != "" {
				return fixed
			}
		}
		return ""
	}

	pkgName := strings.TrimSpace(pkg.Name)
	hostEco := strings.TrimSpace(pkg.Ecosystem)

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
		if fixed := firstFixedInAffected(aff, pkg.Version); fixed != "" {
			return fixed
		}
	}

	// Pass 2: exact package name + release-compatible ecosystem match (e.g. Ubuntu:20.04 <-> Ubuntu:20.04:LTS).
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
		if fixed := firstFixedInAffected(aff, pkg.Version); fixed != "" {
			return fixed
		}
	}

	// Pass 3: Ubuntu/Debian binary package listed in ecosystem_specific.binaries + matching ecosystem.
	for _, aff := range v.Affected {
		if !osvEcosystemMatches(aff.Package.Ecosystem, hostEco) {
			continue
		}
		if affectedMatchesBinary(aff, pkgName) {
			if fixed := firstFixedInAffected(aff, pkg.Version); fixed != "" {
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
	decErr := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&parsed)
	_ = resp.Body.Close()
	if decErr != nil {
		return osvBatchResp{}, decErr
	}
	return parsed, nil
}

// QueryOSVBatch queries OSV.dev querybatch in chunks of 500, follows next_page_token pagination,
// enriches {id, modified} stubs via bounded GET /v1/vulns/<id> calls, and annotates CISA KEV status.
func (c *VulnsCollector) QueryOSVBatch(ctx context.Context, pkgs []PackageRef, kevSet map[string]struct{}) ([]core.VulnFinding, error) {
	c.mu.RLock()
	endpoint := c.osvURL
	client := c.httpClient
	c.mu.RUnlock()

	if len(pkgs) == 0 {
		return nil, nil
	}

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
			queries[i].Package.Ecosystem = p.Ecosystem
		}
		parsed, err := postOSVBatch(ctx, client, endpoint, queries)
		if err != nil {
			return nil, err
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
				break // keep already-fetched pages on transient pagination error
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

		batches = append(batches, parsed)
	}

	// Real OSV.dev querybatch returns {id, modified} stubs; fetch full advisory details
	// gracefully (leaving full mock querybatch responses untouched).
	c.enrichOSVStubs(ctx, client, endpoint, pkgs, batches, kevSet)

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
				cve := normalizeCVEID(v.ID)
				if cve == "" {
					cve = v.ID
				}
				isKEV := false
				if _, ok := kevSet[cve]; ok {
					isKEV = true
				}
				if _, ok := kevSet[strings.ToUpper(v.ID)]; ok {
					isKEV = true
				}
				for _, a := range v.Aliases {
					norm := normalizeCVEID(a)
					if strings.HasPrefix(norm, "CVE-") {
						cve = norm
					}
					if _, ok := kevSet[norm]; ok {
						isKEV = true
					}
				}
				var upstreamCVEs []string
				for _, u := range v.Upstream {
					norm := normalizeCVEID(u)
					if strings.HasPrefix(norm, "CVE-") {
						upstreamCVEs = append(upstreamCVEs, norm)
						if _, ok := kevSet[norm]; ok {
							isKEV = true
						}
					}
				}
				if !strings.HasPrefix(cve, "CVE-") && len(upstreamCVEs) == 1 {
					cve = upstreamCVEs[0]
				}
				if v.isStub() && !isKEV && !p.Exposed && strings.TrimSpace(p.Service) == "" {
					continue
				}
				patchVer := extractOSVPatchVersion(v, p)
				summary := v.Summary
				if summary == "" {
					summary = v.Details
				}
				if len(summary) > 280 {
					summary = summary[:280]
				}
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
	return filterAndDeduplicateVulns(findings), nil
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

// comparePkgVersion compares package versions so older/lower versions sort first (-1).
// Uses semver comparison when both versions parse as semver, falling back to natural
// segment-by-segment numeric/lexicographic comparison (handling dpkg versions like
// 2.35-0ubuntu3.11 vs 2.35-0ubuntu3.18).
func comparePkgVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	if cmp, ok := compareSemver(a, b); ok {
		return cmp
	}
	// Strip optional dpkg epoch ("1:2.3.4") and compare epochs numerically first.
	splitEpoch := func(v string) (int, string) {
		if idx := strings.IndexByte(v, ':'); idx > 0 {
			if ep, err := strconv.Atoi(v[:idx]); err == nil {
				return ep, v[idx+1:]
			}
		}
		return 0, v
	}
	epA, restA := splitEpoch(a)
	epB, restB := splitEpoch(b)
	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	// Natural digit-run vs non-digit-run comparison.
	ia, ib := 0, 0
	for ia < len(restA) && ib < len(restB) {
		da := restA[ia] >= '0' && restA[ia] <= '9'
		db := restB[ib] >= '0' && restB[ib] <= '9'
		if da && db {
			ja := ia
			for ja < len(restA) && restA[ja] >= '0' && restA[ja] <= '9' {
				ja++
			}
			jb := ib
			for jb < len(restB) && restB[jb] >= '0' && restB[jb] <= '9' {
				jb++
			}
			na, errA := strconv.ParseUint(restA[ia:ja], 10, 64)
			nb, errB := strconv.ParseUint(restB[ib:jb], 10, 64)
			if errA == nil && errB == nil && na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			if restA[ia:ja] != restB[ib:jb] {
				if restA[ia:ja] < restB[ib:jb] {
					return -1
				}
				return 1
			}
			ia, ib = ja, jb
			continue
		}
		if restA[ia] != restB[ib] {
			if restA[ia] < restB[ib] {
				return -1
			}
			return 1
		}
		ia++
		ib++
	}
	switch {
	case len(restA)-ia < len(restB)-ib:
		return -1
	case len(restA)-ia > len(restB)-ib:
		return 1
	default:
		return 0
	}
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
			if comparePkgVersion(f.Version, cur.Version) < 0 {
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
		out, err := exec.CommandContext(ctx, "apt-cache", "policy", "--", pkgName).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	if _, err := exec.LookPath("apk"); err == nil {
		out, err := exec.CommandContext(ctx, "apk", "policy", pkgName).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	for _, bin := range []string{"dnf", "yum"} {
		if _, err := exec.LookPath(bin); err == nil {
			out, _ := exec.CommandContext(ctx, bin, "list", "--showduplicates", "--", pkgName).CombinedOutput()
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
	_ = os.MkdirAll(filepath.Dir(c.cachePath), 0o700)
	data, err := json.Marshal(findings)
	if err == nil {
		_ = os.WriteFile(c.cachePath, data, 0o600)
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
