package agent

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"vigil/internal/core"
)

// --- Collector structured evidence extractors, accumulator & target helpers ---

func canonicalCacheTargetKey(op, target string) string {
	opNorm := strings.ToLower(strings.TrimSpace(op))
	tgt := strings.TrimSpace(target)
	if tgt == "" {
		switch opNorm {
		case "journal_vacuum":
			tgt = "/var/log/journal"
		case "apt_clean":
			tgt = "/var/cache/apt/archives"
		case "docker_builder_prune":
			tgt = "docker:build_cache"
		case "docker_image_prune":
			tgt = "docker:unused_images"
		case "tmp_stale_clean":
			tgt = "/tmp"
		}
	}
	if strings.HasPrefix(tgt, "/") {
		tgt = filepath.Clean(tgt)
	}
	return opNorm + "|" + tgt
}

func (s *actionTargetScope) extractFingerprintTargets(fp string) {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return
	}
	// Collector fingerprints follow "<kind>:<node>:<rest>" (where rest may hold IPv6 with colons).
	parts := strings.SplitN(fp, ":", 3)
	if len(parts) < 3 {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(parts[0]))
	rest := strings.TrimSpace(parts[2])
	if rest == "" {
		return
	}
	switch kind {
	case "ssh_brute", "path_traversal", "http_brute", "id_enum", "high_egress":
		if norm, ok := normalizeIPToken(rest); ok {
			s.ips[norm] = struct{}{}
		}
	case "service_down":
		// service_down:<node>:<kind>:<name>
		if sub := strings.SplitN(rest, ":", 2); len(sub) == 2 {
			name := strings.TrimSpace(sub[1])
			if isValidCollectorTargetIdent(name) {
				if norm := normalizeServiceToken(name); norm != "" {
					s.services[norm] = struct{}{}
				}
			}
		}
	case "docker_risk":
		// docker_risk:<node>:<name>
		if isValidCollectorTargetIdent(rest) {
			if norm := normalizeServiceToken(rest); norm != "" {
				s.services[norm] = struct{}{}
			}
		}
	case "open_proxy", "unauth_redis", "unauth_docker", "http_exposure":
		// <kind>:<node>:<port>
		if port, err := strconv.Atoi(rest); err == nil && port >= 1 && port <= 65535 {
			s.ports[port] = struct{}{}
		}
	case "proxy_fanout":
		// proxy_fanout:<node>:<pid>:<port>
		if sub := strings.SplitN(rest, ":", 2); len(sub) == 2 {
			if pid, err := strconv.Atoi(strings.TrimSpace(sub[0])); err == nil && pid > 1 {
				s.pids[pid] = struct{}{}
			}
			if port, err := strconv.Atoi(strings.TrimSpace(sub[1])); err == nil && port >= 1 && port <= 65535 {
				s.ports[port] = struct{}{}
			}
		}
	case "vuln":
		// vuln:<node>:<cve>:<pkg>
		if sub := strings.SplitN(rest, ":", 2); len(sub) == 2 && !strings.EqualFold(sub[0], "summary") {
			if pkg := strings.ToLower(strings.TrimSpace(sub[1])); isValidCollectorTargetIdent(pkg) {
				s.packages[pkg] = struct{}{}
				s.entities[pkg] = struct{}{}
			}
		}
	}
}

// extractCollectorJSONTargets extracts strictly typed top-level collector fields from
// JSON-serialized sig.RawData (produced by upsertSignalIncident) or structured
// collector evidence JSON produced by AssessVulns/RunThreatHunt. Free-text evidence
// and untrusted prose keys (e.g. detail/warnings/findings/cmdline/message) are ignored.
func (s *actionTargetScope) extractCollectorJSONTargets(source, evidence string) {
	trimmed := strings.TrimSpace(evidence)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || len(obj) == 0 {
		return
	}
	for _, key := range []string{"ip", "source_ip", "remote_ip"} {
		if raw, ok := obj[key].(string); ok {
			if norm, ok := normalizeIPToken(raw); ok {
				s.ips[norm] = struct{}{}
			}
		}
	}
	if list, ok := obj["ips"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok {
				if norm, ok := normalizeIPToken(raw); ok {
					s.ips[norm] = struct{}{}
				}
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(source), "ddos_logs") {
		if list, ok := obj["top_sources"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if norm, ok := normalizeIPToken(v); ok {
						s.ips[norm] = struct{}{}
					}
				case map[string]any:
					if raw, ok := v["ip"].(string); ok {
						if norm, ok := normalizeIPToken(raw); ok {
							s.ips[norm] = struct{}{}
						}
					}
				}
			}
		}
	}
	if port, ok := jsonIntValue(obj["port"]); ok && port >= 1 && port <= 65535 {
		s.ports[port] = struct{}{}
	}
	if list, ok := obj["ports"].([]any); ok {
		for _, item := range list {
			if port, ok := jsonIntValue(item); ok && port >= 1 && port <= 65535 {
				s.ports[port] = struct{}{}
			}
		}
	}
	if pid, ok := jsonIntValue(obj["pid"]); ok && pid > 1 {
		s.pids[pid] = struct{}{}
	}
	if list, ok := obj["pids"].([]any); ok {
		for _, item := range list {
			if pid, ok := jsonIntValue(item); ok && pid > 1 {
				s.pids[pid] = struct{}{}
			}
		}
	}
	svcKeys := []string{"unit", "service", "container"}
	if strings.EqualFold(strings.TrimSpace(source), "services") {
		svcKeys = append(svcKeys, "name")
	}
	for _, key := range svcKeys {
		if raw, ok := obj[key].(string); ok && isValidCollectorTargetIdent(raw) {
			if norm := normalizeServiceToken(raw); norm != "" {
				s.services[norm] = struct{}{}
			}
		}
	}
	if list, ok := obj["services"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
				if norm := normalizeServiceToken(raw); norm != "" {
					s.services[norm] = struct{}{}
				}
			}
		}
	}
	for _, pkgKey := range []string{"pkg", "package"} {
		if raw, ok := obj[pkgKey].(string); ok && isValidCollectorTargetIdent(raw) {
			norm := strings.ToLower(strings.TrimSpace(raw))
			s.packages[norm] = struct{}{}
			s.entities[norm] = struct{}{}
		}
	}
	if list, ok := obj["packages"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
				norm := strings.ToLower(strings.TrimSpace(raw))
				s.packages[norm] = struct{}{}
				s.entities[norm] = struct{}{}
			}
		}
	}
	if raw, ok := obj["cve"].(string); ok && isValidCollectorTargetIdent(raw) {
		s.entities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
	}
	if list, ok := obj["cves"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
				s.entities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
			}
		}
	}
	if list, ok := obj["safe_cache_targets"].([]any); ok {
		for _, item := range list {
			raw, ok := item.(string)
			if !ok {
				continue
			}
			op, tgt, found := strings.Cut(strings.TrimSpace(raw), "|")
			if !found || op == "" {
				continue
			}
			s.cacheTargets[canonicalCacheTargetKey(op, tgt)] = struct{}{}
		}
	}
}

func jsonIntValue(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		i := int(n)
		if float64(i) == n {
			return i, true
		}
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func isValidCollectorTargetIdent(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' || b == '@' {
			continue
		}
		return false
	}
	return true
}

func normalizeIPToken(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	trimmed = strings.Trim(trimmed, "[]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String(), true
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		return pfx.Addr().Unmap().String(), true
	}
	return "", false
}

func normalizeServiceToken(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".service")
	return n
}

// vulnAssessFingerprint returns a single stable per-node incident fingerprint so
// vulnerability re-assessments update the active assessment in place instead of spawning
// duplicate open incidents whenever a CVE is added or removed.
func vulnAssessFingerprint(nodeID string, _ []core.VulnFinding) string {
	return fmt.Sprintf("vuln:%s:assessment", strings.TrimSpace(nodeID))
}

// mergeSafeCacheTargetsIntoEvidence merges collector-observed safe_cache_targets from
// inspect_disk_usage into an existing JSON evidence object (such as survival metrics) so
// ExecuteResolve can authorize clean_cache against collector-verified targets.
func mergeSafeCacheTargetsIntoEvidence(existingEvidence string, acc *collectorEvidenceAccumulator) string {
	if acc == nil {
		return existingEvidence
	}
	acc.mu.Lock()
	if len(acc.cacheTargets) == 0 {
		acc.mu.Unlock()
		return existingEvidence
	}
	targets := sortedMapKeys(acc.cacheTargets)
	acc.mu.Unlock()

	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(existingEvidence)), &obj); err != nil || obj == nil {
		return acc.EncodeJSON("survival")
	}
	obj["safe_cache_targets"] = targets
	b, err := json.Marshal(obj)
	if err != nil {
		return existingEvidence
	}
	return string(b)
}

const (
	maxVulnEvidenceItems = 256
	maxHuntEvidenceItems = 128
)

var reProcExePID = regexp.MustCompile(`^/proc/([1-9][0-9]{0,6})/exe$`)

type vulnCollectorEvidence struct {
	TotalFindings int      `json:"total_findings"`
	Services      []string `json:"services"`
	Packages      []string `json:"packages"`
	Ports         []int    `json:"ports"`
	CVEs          []string `json:"cves"`
}

func extractVulnServiceTokens(raw string) ([]string, []int) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var svcs []string
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if idx := strings.LastIndexByte(tok, ':'); idx > 0 {
			if port, err := strconv.Atoi(strings.TrimSpace(tok[idx+1:])); err == nil && port >= 1 && port <= 65535 {
				ports = append(ports, port)
				tok = strings.TrimSpace(tok[:idx])
			}
		}
		if isValidCollectorTargetIdent(tok) {
			if norm := normalizeServiceToken(tok); norm != "" {
				svcs = append(svcs, norm)
			}
		}
	}
	return svcs, ports
}

// buildVulnCollectorEvidence builds an immutable structured collector JSON summary directly
// from vuln scanner findings (never LLM prose) so ExecuteResolve has collector-verified
// services, packages, ports, and CVEs for operator-approved remediation.
func buildVulnCollectorEvidence(vulns []core.VulnFinding, extraPorts map[int]struct{}) string {
	sorted := make([]core.VulnFinding, len(vulns))
	copy(sorted, vulns)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		ta, tb := vulnPriorityTier(a), vulnPriorityTier(b)
		if ta != tb {
			return ta < tb
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		return a.Pkg < b.Pkg
	})

	svcSet := make(map[string]struct{})
	pkgSet := make(map[string]struct{})
	portSet := make(map[int]struct{})
	cveSet := make(map[string]struct{})

	for _, v := range sorted {
		svcs, ports := extractVulnServiceTokens(v.Service)
		for _, svc := range svcs {
			if len(svcSet) < maxVulnEvidenceItems {
				svcSet[svc] = struct{}{}
			}
		}
		for _, p := range ports {
			if len(portSet) < maxVulnEvidenceItems {
				portSet[p] = struct{}{}
			}
		}
		if pkg := strings.ToLower(strings.TrimSpace(v.Pkg)); isValidCollectorTargetIdent(pkg) && len(pkgSet) < maxVulnEvidenceItems {
			pkgSet[pkg] = struct{}{}
		}
		if cve := strings.ToUpper(strings.TrimSpace(v.CVE)); isValidCollectorTargetIdent(cve) && len(cveSet) < maxVulnEvidenceItems {
			cveSet[cve] = struct{}{}
		}
	}
	for p := range extraPorts {
		if p >= 1 && p <= 65535 && len(portSet) < maxVulnEvidenceItems {
			portSet[p] = struct{}{}
		}
	}

	services := sortedMapKeys(svcSet)
	if services == nil {
		services = []string{}
	}
	packages := sortedMapKeys(pkgSet)
	if packages == nil {
		packages = []string{}
	}
	ports := sortedIntKeys(portSet)
	if ports == nil {
		ports = []int{}
	}
	cves := sortedMapKeys(cveSet)
	if cves == nil {
		cves = []string{}
	}

	return mustMarshalJSON(vulnCollectorEvidence{
		TotalFindings: len(vulns),
		Services:      services,
		Packages:      packages,
		Ports:         ports,
		CVEs:          cves,
	})
}

type huntCollectorEvidence struct {
	Source           string   `json:"source"`
	IPs              []string `json:"ips"`
	Services         []string `json:"services"`
	PIDs             []int    `json:"pids"`
	Ports            []int    `json:"ports"`
	SafeCacheTargets []string `json:"safe_cache_targets,omitempty"`
}

// collectorEvidenceAccumulator captures strictly typed target identifiers observed in
// trusted read-only collector tool JSON outputs during RunThreatHunt / AssessVulns / AnalyzeDiskHygiene.
// It ignores LLM prose and attacker-controlled free-text fields (cmdline, warnings,
// cwd, detail, working_dir, image, logs, HTTP bodies, config snippets).
type collectorEvidenceAccumulator struct {
	mu           sync.Mutex
	diskOnly     bool
	ips          map[string]struct{}
	services     map[string]struct{}
	pids         map[int]struct{}
	ports        map[int]struct{}
	directPIDs   map[int]struct{}
	directPorts  map[int]struct{}
	servicePorts map[string]map[int]struct{}
	cacheTargets map[string]struct{}
}

func newCollectorEvidenceAccumulator() *collectorEvidenceAccumulator {
	return &collectorEvidenceAccumulator{
		ips:          make(map[string]struct{}),
		services:     make(map[string]struct{}),
		pids:         make(map[int]struct{}),
		ports:        make(map[int]struct{}),
		directPIDs:   make(map[int]struct{}),
		directPorts:  make(map[int]struct{}),
		servicePorts: make(map[string]map[int]struct{}),
		cacheTargets: make(map[string]struct{}),
	}
}

// newDiskOnlyEvidenceAccumulator captures ONLY safe_cache_targets from inspect_disk_usage,
// preventing list_services/get_survival from polluting disk_hygiene or survival evidence.
func newDiskOnlyEvidenceAccumulator() *collectorEvidenceAccumulator {
	a := newCollectorEvidenceAccumulator()
	a.diskOnly = true
	return a
}

func (a *collectorEvidenceAccumulator) addIP(raw string) {
	norm, ok := normalizeIPToken(raw)
	if !ok {
		return
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return
	}
	if len(a.ips) < maxHuntEvidenceItems {
		a.ips[norm] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addService(raw string) {
	if !isValidCollectorTargetIdent(raw) {
		return
	}
	if norm := normalizeServiceToken(raw); norm != "" && len(a.services) < maxHuntEvidenceItems {
		a.services[norm] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addPID(pid int) {
	if pid > 1 && len(a.pids) < maxHuntEvidenceItems {
		a.pids[pid] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addDirectPID(pid int) {
	a.addPID(pid)
	if pid > 1 && len(a.directPIDs) < maxHuntEvidenceItems {
		a.directPIDs[pid] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addPort(port int) {
	if port >= 1 && port <= 65535 && len(a.ports) < maxHuntEvidenceItems {
		a.ports[port] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addDirectPort(port int) {
	a.addPort(port)
	if port >= 1 && port <= 65535 && len(a.directPorts) < maxHuntEvidenceItems {
		a.directPorts[port] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addServicePort(rawSvc string, port int) {
	if port < 1 || port > 65535 || !isValidCollectorTargetIdent(rawSvc) {
		return
	}
	norm := normalizeServiceToken(rawSvc)
	if norm == "" {
		return
	}
	if a.servicePorts[norm] == nil {
		a.servicePorts[norm] = make(map[int]struct{})
	}
	if len(a.servicePorts[norm]) < maxHuntEvidenceItems {
		a.servicePorts[norm][port] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) ObserveToolOutput(toolName, rawOutput string) {
	if a == nil {
		return
	}
	trimmed := strings.TrimSpace(rawOutput)
	if trimmed == "" {
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.diskOnly && toolName != "inspect_disk_usage" {
		return
	}

	switch toolName {
	case "net_connections":
		type netConnRow struct {
			LocalPort  int    `json:"local_port"`
			RemoteAddr string `json:"remote_addr"`
			PID        int    `json:"pid"`
		}
		var env struct {
			Connections []netConnRow `json:"connections"`
		}
		if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Connections != nil {
			for _, r := range env.Connections {
				a.addIP(r.RemoteAddr)
				a.addPort(r.LocalPort)
				a.addPID(r.PID)
			}
			return
		}
		var rows []netConnRow
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				a.addIP(r.RemoteAddr)
				a.addPort(r.LocalPort)
				a.addPID(r.PID)
			}
		}
	case "list_ports":
		var rows []struct {
			Port        int    `json:"port"`
			PID         int    `json:"pid"`
			Service     string `json:"service"`
			ProcessName string `json:"process_name"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				a.addPort(r.Port)
				a.addPID(r.PID)
				a.addService(r.Service)
				a.addServicePort(r.Service, r.Port)
				a.addServicePort(r.ProcessName, r.Port)
			}
		}
	case "list_services":
		var env struct {
			Services []struct {
				Name string `json:"name"`
			} `json:"services"`
		}
		if err := json.Unmarshal([]byte(trimmed), &env); err == nil && len(env.Services) > 0 {
			for _, s := range env.Services {
				a.addService(s.Name)
			}
			return
		}
		var rows []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, s := range rows {
				a.addService(s.Name)
			}
		}
	case "get_survival":
		var surv struct {
			TopCPU []struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			} `json:"top_cpu"`
			TopMem []struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			} `json:"top_mem"`
			TopIO []struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			} `json:"top_io"`
		}
		if err := json.Unmarshal([]byte(trimmed), &surv); err == nil {
			for _, list := range [][]struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			}{surv.TopCPU, surv.TopMem, surv.TopIO} {
				for _, p := range list {
					if !p.IsProtected {
						a.addPID(p.PID)
					}
				}
			}
		}
	case "inspect_process":
		var proc struct {
			PID         int  `json:"pid"`
			IsProtected bool `json:"is_protected"`
		}
		if err := json.Unmarshal([]byte(trimmed), &proc); err == nil && !proc.IsProtected {
			a.addPID(proc.PID)
		}
	case "check_proxy":
		var px struct {
			Port int `json:"port"`
		}
		if err := json.Unmarshal([]byte(trimmed), &px); err == nil {
			a.addDirectPort(px.Port)
		}
	case "list_vulns":
		var rows []struct {
			Service string `json:"service"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				svcs, ports := extractVulnServiceTokens(r.Service)
				for _, svc := range svcs {
					a.addService(svc)
				}
				for _, p := range ports {
					a.addPort(p)
				}
			}
		}
	case "check_persistence":
		var env struct {
			Findings []struct {
				File string `json:"file"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Findings != nil {
			for _, r := range env.Findings {
				if m := reProcExePID.FindStringSubmatch(strings.TrimSpace(r.File)); len(m) == 2 {
					if pid, err := strconv.Atoi(m[1]); err == nil {
						a.addDirectPID(pid)
					}
				}
			}
			return
		}
		var rows []struct {
			File string `json:"file"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				if m := reProcExePID.FindStringSubmatch(strings.TrimSpace(r.File)); len(m) == 2 {
					if pid, err := strconv.Atoi(m[1]); err == nil {
						a.addDirectPID(pid)
					}
				}
			}
		}
	case "inspect_disk_usage":
		var rep struct {
			Candidates []struct {
				Op     string `json:"op"`
				Target string `json:"target"`
				Safety string `json:"safety"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rep); err == nil {
			for _, c := range rep.Candidates {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.Safety)), "safe_") {
					op := strings.ToLower(strings.TrimSpace(c.Op))
					if isValidCollectorTargetIdent(op) && len(a.cacheTargets) < maxHuntEvidenceItems {
						a.cacheTargets[canonicalCacheTargetKey(op, c.Target)] = struct{}{}
					}
				}
			}
		}
	}
}

func (a *collectorEvidenceAccumulator) HasTargets() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.ips) > 0 || len(a.services) > 0 || len(a.pids) > 0 || len(a.ports) > 0 || len(a.cacheTargets) > 0
}

// ToValidationScope returns an actionTargetScope populated from all collector tool outputs
// observed during the workflow so LLM-proposed PlannedActions can be strictly validated
// without dumping bulk inventory into inc.Evidence.
func (a *collectorEvidenceAccumulator) ToValidationScope(source string, approved core.RecommendedAction) *actionTargetScope {
	s := newEmptyActionTargetScope(source, approved)
	if a == nil {
		return s
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for ip := range a.ips {
		s.ips[ip] = struct{}{}
	}
	for svc := range a.services {
		s.services[svc] = struct{}{}
	}
	for pid := range a.pids {
		s.pids[pid] = struct{}{}
	}
	for port := range a.ports {
		s.ports[port] = struct{}{}
	}
	for ck := range a.cacheTargets {
		s.cacheTargets[ck] = struct{}{}
	}
	return s
}

func (a *collectorEvidenceAccumulator) PortsForVulns(vulns []core.VulnFinding) map[int]struct{} {
	if a == nil || len(vulns) == 0 {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.servicePorts) == 0 {
		return nil
	}
	out := make(map[int]struct{})
	for _, v := range vulns {
		svcs, _ := extractVulnServiceTokens(v.Service)
		for _, svc := range svcs {
			for p := range a.servicePorts[svc] {
				out[p] = struct{}{}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (a *collectorEvidenceAccumulator) EncodeJSON(source string) string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ips := sortedMapKeys(a.ips)
	if ips == nil {
		ips = []string{}
	}
	services := sortedMapKeys(a.services)
	if services == nil {
		services = []string{}
	}
	pids := sortedIntKeys(a.pids)
	if pids == nil {
		pids = []int{}
	}
	ports := sortedIntKeys(a.ports)
	if ports == nil {
		ports = []int{}
	}
	return mustMarshalJSON(huntCollectorEvidence{
		Source:           source,
		IPs:              ips,
		Services:         services,
		PIDs:             pids,
		Ports:            ports,
		SafeCacheTargets: sortedMapKeys(a.cacheTargets),
	})
}

// EncodeFilteredJSON encodes ONLY targets explicitly validated in planned actions plus
// direct finding targets (check_persistence PIDs, check_proxy ports, safe_cache_targets),
// never bulk-vacuuming unrelated host inventory from list_services/list_ports/net_connections/get_survival.
func (a *collectorEvidenceAccumulator) EncodeFilteredJSON(source string, planned []core.PlannedAction) string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ipSet := make(map[string]struct{})
	svcSet := make(map[string]struct{})
	pidSet := make(map[int]struct{})
	portSet := make(map[int]struct{})
	cacheSet := make(map[string]struct{})

	for pid := range a.directPIDs {
		pidSet[pid] = struct{}{}
	}
	for port := range a.directPorts {
		portSet[port] = struct{}{}
	}
	for ck := range a.cacheTargets {
		cacheSet[ck] = struct{}{}
	}

	for _, pa := range planned {
		switch strings.ToLower(strings.TrimSpace(pa.Tool)) {
		case "systemd_action", "docker_action":
			if svc := normalizeServiceToken(pa.Target); svc != "" {
				if _, ok := a.services[svc]; ok {
					svcSet[svc] = struct{}{}
				}
			}
		case "firewall_action":
			if strings.EqualFold(pa.Op, "close_port") {
				if p, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil {
					if _, ok := a.ports[p]; ok {
						portSet[p] = struct{}{}
					}
				}
			} else if ip, ok := normalizeIPToken(pa.Target); ok {
				if _, exists := a.ips[ip]; exists {
					ipSet[ip] = struct{}{}
				}
			}
		case "crowdsec_ban":
			if ip, ok := normalizeIPToken(pa.Target); ok {
				if _, exists := a.ips[ip]; exists {
					ipSet[ip] = struct{}{}
				}
			}
		case "freeze_process", "kill_process", "save_evidence":
			if pid, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil && pid > 1 {
				if _, ok := a.pids[pid]; ok {
					pidSet[pid] = struct{}{}
				}
			}
		case "clean_cache":
			ck := canonicalCacheTargetKey(pa.Op, pa.Target)
			if _, ok := a.cacheTargets[ck]; ok {
				cacheSet[ck] = struct{}{}
			}
		}
	}

	if len(ipSet) == 0 && len(svcSet) == 0 && len(pidSet) == 0 && len(portSet) == 0 && len(cacheSet) == 0 {
		return ""
	}
	ips := sortedMapKeys(ipSet)
	if ips == nil {
		ips = []string{}
	}
	services := sortedMapKeys(svcSet)
	if services == nil {
		services = []string{}
	}
	pids := sortedIntKeys(pidSet)
	if pids == nil {
		pids = []int{}
	}
	ports := sortedIntKeys(portSet)
	if ports == nil {
		ports = []int{}
	}
	return mustMarshalJSON(huntCollectorEvidence{
		Source:           source,
		IPs:              ips,
		Services:         services,
		PIDs:             pids,
		Ports:            ports,
		SafeCacheTargets: sortedMapKeys(cacheSet),
	})
}
