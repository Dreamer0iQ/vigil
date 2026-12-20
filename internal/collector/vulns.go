package collector

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
	maxVulnDetailFetch   = 100
	vulnDetailConc       = 6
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
			c.mu.Unlock()
			return nil, nil
		}
		return nil, err
	}

	c.mu.Lock()
	c.latest = findings
	if len(kevSet) > 0 {
		c.kevSet = kevSet
	}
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

func vulnSeverity(vf core.VulnFinding) core.Severity {
	if vf.KEV && vf.Exposed {
		return core.SeverityCritical
	}
	if vf.KEV || vf.CVSS >= 8.0 || (vf.Exposed && vf.CVSS >= 7.0) {
		return core.SeverityHigh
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

// CollectInventory gathers dpkg/apk packages and Go buildinfo from listening service binaries.
func (c *VulnsCollector) CollectInventory(ctx context.Context) []PackageRef {
	var pkgs []PackageRef
	seen := make(map[string]struct{})
	add := func(p PackageRef) {
		key := p.Ecosystem + ":" + p.Name + "@" + p.Version
		if p.Name == "" || p.Version == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		pkgs = append(pkgs, p)
	}

	// 1. Go debug/buildinfo from listening PIDs & collect listening service names for exposure correlation.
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
		for _, pe := range ports {
			if pe.PID <= 0 {
				continue
			}
			exe, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pe.PID), "exe"))
			if err != nil {
				continue
			}
			exe = strings.TrimSuffix(exe, " (deleted)")
			refs, err := InspectGoBinary(exe)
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
	}

	// 2. Debian/Ubuntu packages (dpkg-query) - up to maxInventoryPackages, chunked in querybatch.
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		detectedEco := detectDPKGEcosystem(osReleasePath)
		out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n").Output()
		if err == nil {
			scanner := bufio.NewScanner(bytes.NewReader(out))
			count := 0
			for scanner.Scan() && count < maxInventoryPackages {
				parts := strings.Split(scanner.Text(), "\t")
				if len(parts) == 2 {
					eco := detectedEco
					if eco == "" {
						if strings.Contains(strings.ToLower(parts[1]), "ubuntu") {
							eco = "Ubuntu"
						} else {
							eco = "Debian"
						}
					}
					svc, exposed := correlatePackageExposure(parts[0], ports)
					add(PackageRef{Name: parts[0], Version: parts[1], Ecosystem: eco, Service: svc, Exposed: exposed})
					count++
				}
			}
		}
	}

	// 3. Alpine packages (apk) if present.
	if _, err := exec.LookPath("apk"); err == nil {
		out, err := exec.CommandContext(ctx, "apk", "info", "-v").Output()
		if err == nil {
			scanner := bufio.NewScanner(bytes.NewReader(out))
			count := 0
			for scanner.Scan() && count < maxInventoryPackages {
				line := strings.TrimSpace(scanner.Text())
				if idx := strings.LastIndex(line, "-"); idx > 0 {
					pkgName := line[:idx]
					svc, exposed := correlatePackageExposure(pkgName, ports)
					add(PackageRef{Name: pkgName, Version: line[idx+1:], Ecosystem: "Alpine", Service: svc, Exposed: exposed})
					count++
				}
			}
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

func correlatePackageExposure(pkgName string, ports []core.PortExposure) (service string, exposed bool) {
	if len(ports) == 0 {
		return "", false
	}
	lowerPkg := strings.ToLower(pkgName)
	for _, pe := range ports {
		if !pe.Public {
			continue
		}
		proc := strings.ToLower(strings.TrimSpace(pe.ProcessName))
		if proc == "" {
			continue
		}
		if strings.HasPrefix(lowerPkg, proc) || strings.Contains(proc, lowerPkg) {
			return pe.ProcessName, true
		}
		for pkgPrefix, procNames := range servicePackageAliases {
			if strings.HasPrefix(lowerPkg, pkgPrefix) {
				for _, pn := range procNames {
					if strings.Contains(proc, pn) {
						return pe.ProcessName, true
					}
				}
			}
		}
	}
	return "", false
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
	var refs []PackageRef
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
		if dep.Path == "" || dep.Version == "" || dep.Version == "(devel)" {
			continue
		}
		refs = append(refs, PackageRef{
			Name:      dep.Path,
			Version:   dep.Version,
			Ecosystem: "Go",
			BinaryAge: ageDays,
		})
	}
	return refs, nil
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
	Version string `json:"version"`
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
}

type osvVuln struct {
	ID       string   `json:"id"`
	Modified string   `json:"modified,omitempty"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (v osvVuln) isStub() bool {
	return len(v.Aliases) == 0 && v.Summary == "" && v.Details == "" && len(v.Affected) == 0 && len(v.Severity) == 0
}

type osvBatchResp struct {
	Results []struct {
		Vulns []osvVuln `json:"vulns"`
	} `json:"results"`
}

func deriveOSVVulnBaseURL(batchURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(batchURL), "/")
	if strings.HasSuffix(trimmed, "/querybatch") {
		return strings.TrimSuffix(trimmed, "/querybatch") + "/vulns/"
	}
	return trimmed + "/vulns/"
}

func (c *VulnsCollector) fetchOSVVulnDetail(ctx context.Context, client *http.Client, baseURL, id string) (osvVuln, bool) {
	if id == "" || strings.Contains(id, "/") || strings.Contains(id, "..") {
		return osvVuln{}, false
	}
	c.mu.RLock()
	cached, ok := c.vulnCache[id]
	c.mu.RUnlock()
	if ok {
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
	c.mu.Lock()
	if c.vulnCache == nil {
		c.vulnCache = make(map[string]osvVuln)
	}
	c.vulnCache[id] = detail
	c.mu.Unlock()
	return detail, true
}

func (c *VulnsCollector) enrichOSVStubs(ctx context.Context, client *http.Client, batchURL string, batches []osvBatchResp) {
	// Collect unique stub IDs capped at maxVulnDetailFetch.
	seen := make(map[string]struct{})
	var todo []string
	for _, b := range batches {
		for _, res := range b.Results {
			for _, v := range res.Vulns {
				if v.ID == "" || !v.isStub() {
					continue
				}
				if _, ok := seen[v.ID]; ok {
					continue
				}
				seen[v.ID] = struct{}{}
				todo = append(todo, v.ID)
				if len(todo) >= maxVulnDetailFetch {
					break
				}
			}
			if len(todo) >= maxVulnDetailFetch {
				break
			}
		}
		if len(todo) >= maxVulnDetailFetch {
			break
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
	for _, id := range todo {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if d, ok := c.fetchOSVVulnDetail(ctx, client, baseURL, id); ok {
				fmu.Lock()
				fetched[id] = d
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

func parseOSVCVSS(v osvVuln, isKEV bool) float64 {
	for _, s := range v.Severity {
		score := strings.TrimSpace(s.Score)
		if score == "" {
			continue
		}
		if val, err := strconv.ParseFloat(score, 64); err == nil && val > 0 && val <= 10.0 {
			return val
		}
	}
	switch strings.ToUpper(strings.TrimSpace(v.DatabaseSpecific.Severity)) {
	case "CRITICAL":
		return 9.0
	case "HIGH":
		return 7.5
	case "MODERATE", "MEDIUM":
		return 5.5
	case "LOW":
		return 3.0
	}
	if isKEV {
		return 9.0
	}
	return 0.0
}

// QueryOSVBatch queries OSV.dev querybatch in chunks of 500, enriches {id, modified} stubs
// via bounded GET /v1/vulns/<id> calls, and annotates CISA KEV status.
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
		bodyBytes, err := json.Marshal(map[string]any{"queries": queries})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("OSV querybatch status %d", resp.StatusCode)
		}
		var parsed osvBatchResp
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&parsed)
		_ = resp.Body.Close()
		if decErr != nil {
			return nil, decErr
		}
		batches = append(batches, parsed)
	}

	// Real OSV.dev querybatch returns {id, modified} stubs; fetch full advisory details
	// gracefully (leaving full mock querybatch responses untouched).
	c.enrichOSVStubs(ctx, client, endpoint, batches)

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
				cve := v.ID
				isKEV := false
				if _, ok := kevSet[strings.ToUpper(v.ID)]; ok {
					isKEV = true
				}
				for _, a := range v.Aliases {
					up := strings.ToUpper(a)
					if strings.HasPrefix(up, "CVE-") {
						cve = up
					}
					if _, ok := kevSet[up]; ok {
						isKEV = true
					}
				}
				patchVer := ""
				for _, aff := range v.Affected {
					for _, r := range aff.Ranges {
						for _, ev := range r.Events {
							if ev.Fixed != "" {
								patchVer = ev.Fixed
								break
							}
						}
						if patchVer != "" {
							break
						}
					}
					if patchVer != "" {
						break
					}
				}
				summary := v.Summary
				if summary == "" {
					summary = v.Details
				}
				if len(summary) > 280 {
					summary = summary[:280]
				}
				cvss := parseOSVCVSS(v, isKEV)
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
	return findings, nil
}

// CheckPackagePatch inspects whether apt/apk has an upgrade candidate for pkgName.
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
	return "no supported package manager (apt-cache/apk) available", nil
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
