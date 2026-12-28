package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"vigil/internal/core"
)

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
