package web

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

type metricsTokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// metricsRateLimiter enforces a bounded per-IP token-bucket rate limit on
// unauthenticated public /metrics scrapes.
type metricsRateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	maxEntries int
	entries    map[string]*metricsTokenBucket
}

func newMetricsRateLimiter(ratePerMin float64, burst int, maxEntries int) *metricsRateLimiter {
	if ratePerMin <= 0 {
		ratePerMin = defaultMetricsPublicRatePerMin
	}
	if burst <= 0 {
		burst = defaultMetricsPublicBurst
	}
	if maxEntries <= 0 {
		maxEntries = defaultMetricsPublicMaxEntries
	}
	return &metricsRateLimiter{
		ratePerSec: ratePerMin / 60.0,
		burst:      float64(burst),
		maxEntries: maxEntries,
		entries:    make(map[string]*metricsTokenBucket),
	}
}

func (l *metricsRateLimiter) allow(rawIP string, now time.Time) (bool, time.Duration) {
	if l == nil || l.ratePerSec <= 0 || l.burst <= 0 {
		return true, 0
	}
	key := rateLimitKey(rawIP)
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.entries == nil {
		l.entries = make(map[string]*metricsTokenBucket)
	}
	b, exists := l.entries[key]
	if !exists {
		if len(l.entries) >= l.maxEntries {
			// Reclaim idle buckets that have fully refilled back to burst capacity.
			for k, cand := range l.entries {
				if cand == nil {
					delete(l.entries, k)
					continue
				}
				if elapsed := now.Sub(cand.lastSeen); elapsed > 0 && cand.tokens+elapsed.Seconds()*l.ratePerSec >= l.burst {
					delete(l.entries, k)
				}
			}
			// If still at capacity, evict the oldest-seen entry to keep memory strictly bounded.
			if len(l.entries) >= l.maxEntries {
				var oldestKey string
				var oldestTime time.Time
				for k, cand := range l.entries {
					if oldestKey == "" || cand.lastSeen.Before(oldestTime) {
						oldestKey = k
						oldestTime = cand.lastSeen
					}
				}
				if oldestKey != "" {
					delete(l.entries, oldestKey)
				}
			}
		}
		b = &metricsTokenBucket{
			tokens:   l.burst,
			lastSeen: now,
		}
		l.entries[key] = b
	} else if elapsed := now.Sub(b.lastSeen); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed.Seconds()*l.ratePerSec)
		b.lastSeen = now
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	needed := 1.0 - b.tokens
	waitSec := needed / l.ratePerSec
	retryAfter := time.Duration(math.Ceil(waitSec * float64(time.Second)))
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func promEscapeLabel(val string) string {
	val = strings.ReplaceAll(val, `\`, `\\`)
	val = strings.ReplaceAll(val, `"`, `\"`)
	val = strings.ReplaceAll(val, "\n", `\n`)
	return val
}

func survivalMemPercent(m core.SurvivalMetrics) float64 {
	if m.MemTotalBytes == 0 || m.MemAvailBytes >= m.MemTotalBytes {
		return 0
	}
	return float64(m.MemTotalBytes-m.MemAvailBytes) / float64(m.MemTotalBytes) * 100.0
}

type nodeResourceSample struct {
	nodeID  string
	cpuPct  float64
	memPct  float64
	diskPct float64
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	cfg := s.snapshotConfig()
	if !cfg.Web.MetricsPublic {
		if !s.checkAuthWithRateLimit(w, r) {
			return
		}
	} else if s.authMethod(r) == authNone {
		if allowed, retryAfter := s.metricsPublicLimiter.allow(s.clientIP(r), time.Now()); !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeError(w, http.StatusTooManyRequests, "metrics rate limit exceeded; retry later")
			return
		}
	}

	body, ok := s.renderMetricsCached(r.Context())
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) renderMetricsCached(reqCtx context.Context) ([]byte, bool) {
	ttl := s.metricsCacheTTL

	s.metricsCacheMu.Lock()
	if ttl > 0 && !s.metricsCacheAt.IsZero() && time.Since(s.metricsCacheAt) < ttl {
		body := s.metricsCacheBody
		s.metricsCacheMu.Unlock()
		return body, true
	}
	if fl := s.metricsCacheFlight; fl != nil {
		s.metricsCacheMu.Unlock()
		select {
		case <-fl.done:
			if fl.body == nil {
				return nil, false
			}
			return fl.body, true
		case <-reqCtx.Done():
			return nil, false
		}
	}
	fl := &metricsFlight{done: make(chan struct{})}
	s.metricsCacheFlight = fl
	s.metricsCacheMu.Unlock()

	defer func() {
		s.metricsCacheMu.Lock()
		if fl.body != nil {
			s.metricsCacheBody = fl.body
			s.metricsCacheAt = time.Now()
		}
		s.metricsCacheFlight = nil
		s.metricsCacheMu.Unlock()
		close(fl.done)
	}()

	// Use a detached bounded context so an abrupt client disconnect cannot poison
	// the shared 5s /metrics cache with spurious context.Canceled failures.
	renderCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fl.body = s.renderMetrics(renderCtx)
	return fl.body, true
}

func (s *Server) renderMetrics(ctx context.Context) []byte {
	dbUp := 1
	if s.deps.Store != nil {
		pCtx, pCancel := context.WithTimeout(ctx, 2*time.Second)
		if err := s.deps.Store.Ping(pCtx); err != nil {
			dbUp = 0
		}
		pCancel()
	}
	vigilUp := 1
	if dbUp == 0 {
		vigilUp = 0
	}

	var survival core.SurvivalMetrics
	if s.deps.SurvivalFn != nil {
		survival = s.deps.SurvivalFn(ctx)
	} else if s.deps.Store != nil && dbUp == 1 {
		if hist, err := s.deps.Store.ListMetrics(ctx, "", time.Time{}, 1); err == nil && len(hist) > 0 {
			survival = hist[0]
		}
	}

	incidentsOpen := 0
	vulnsOpen, vulnsKEV, vulnsActionable := 0, 0, 0
	var spendTodayUSD float64

	if s.deps.Store != nil && dbUp == 1 {
		if counts, err := s.deps.Store.CountIncidentsByStatus(ctx); err == nil {
			incidentsOpen = counts[core.IncidentStatusOpen] + counts[core.IncidentStatusResolving]
		}
		if vCounts, err := s.deps.Store.CountOpenVulnsBySeverity(ctx); err == nil {
			vulnsOpen = vCounts["open"]
			vulnsKEV = vCounts["kev"]
			vulnsActionable = vCounts["actionable"]
		}
		if spend, err := s.deps.Store.GetDailySpend(ctx, time.Now().UTC().Format("2006-01-02")); err == nil && spend != nil {
			spendTodayUSD = spend.TotalUSD
		}
	}

	nodes := s.collectNodes(ctx)
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].ID < nodes[j].ID
	})
	nodesTotal := len(nodes)
	nodesOnline, nodesTampered := 0, 0
	for _, n := range nodes {
		switch n.Status {
		case core.NodeStatusOnline:
			nodesOnline++
		case core.NodeStatusTampered:
			nodesTampered++
		}
	}

	var nodeResources []nodeResourceSample
	if s.deps.Store != nil && dbUp == 1 && len(nodes) > 0 {
		if latestByNode, err := s.deps.Store.LatestMetricsAllNodes(ctx); err == nil && len(latestByNode) > 0 {
			seen := make(map[string]struct{}, len(nodes))
			for _, n := range nodes {
				nodeID := strings.TrimSpace(n.ID)
				if nodeID == "" {
					nodeID = strings.TrimSpace(n.Name)
				}
				if nodeID == "" {
					continue
				}
				if _, dup := seen[nodeID]; dup {
					continue
				}
				seen[nodeID] = struct{}{}

				latest, ok := latestByNode[nodeID]
				if !ok && strings.TrimSpace(n.Name) != "" && strings.TrimSpace(n.Name) != nodeID {
					latest, ok = latestByNode[strings.TrimSpace(n.Name)]
				}
				if ok {
					nodeResources = append(nodeResources, nodeResourceSample{
						nodeID:  nodeID,
						cpuPct:  latest.CPUPct,
						memPct:  survivalMemPercent(latest),
						diskPct: latest.DiskPct,
					})
				}
			}
		}
	}

	var b strings.Builder
	writeGauge := func(name, help, val string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n", name, help, name, name, val)
	}

	writeGauge("vigil_up", "Whether the vigil daemon and backing store are healthy (1 = up, 0 = degraded/db unreachable).", fmt.Sprintf("%d", vigilUp))
	writeGauge("vigil_db_up", "Whether the configured Vigil database is reachable (1 = reachable, 0 = unreachable).", fmt.Sprintf("%d", dbUp))
	writeGauge("vigil_cpu_pct", "Current host CPU utilization percentage.", fmt.Sprintf("%.2f", survival.CPUPct))
	writeGauge("vigil_mem_avail_bytes", "Available host memory in bytes.", fmt.Sprintf("%d", survival.MemAvailBytes))
	writeGauge("vigil_disk_pct", "Root filesystem disk usage percentage.", fmt.Sprintf("%.2f", survival.DiskPct))
	writeGauge("vigil_incidents_open", "Number of currently open or resolving security incidents.", fmt.Sprintf("%d", incidentsOpen))
	writeGauge("vigil_vulns_open", "Number of open vulnerability findings.", fmt.Sprintf("%d", vulnsOpen))
	writeGauge("vigil_vulns_kev", "Number of open CISA KEV vulnerability findings.", fmt.Sprintf("%d", vulnsKEV))
	writeGauge("vigil_vulns_actionable", "Number of open actionable vulnerabilities (KEV, internet-exposed, or CVSS >= 7.0).", fmt.Sprintf("%d", vulnsActionable))
	writeGauge("vigil_nodes_total", "Total number of known witness nodes.", fmt.Sprintf("%d", nodesTotal))
	writeGauge("vigil_nodes_online", "Number of witness nodes currently online.", fmt.Sprintf("%d", nodesOnline))
	writeGauge("vigil_nodes_tampered", "Number of witness nodes currently flagged as tampered.", fmt.Sprintf("%d", nodesTampered))
	if len(nodes) > 0 {
		b.WriteString("# HELP vigil_node_status Per-node witness status indicator (1 for the node's current status).\n")
		b.WriteString("# TYPE vigil_node_status gauge\n")
		for _, n := range nodes {
			nodeID := strings.TrimSpace(n.ID)
			if nodeID == "" {
				nodeID = strings.TrimSpace(n.Name)
			}
			if nodeID == "" {
				continue
			}
			st := strings.TrimSpace(n.Status)
			if st == "" {
				st = "unknown"
			}
			fmt.Fprintf(&b, "vigil_node_status{node=\"%s\",status=\"%s\"} 1\n", promEscapeLabel(nodeID), promEscapeLabel(st))
		}
	}
	if len(nodeResources) > 0 {
		b.WriteString("# HELP vigil_node_cpu_percent Latest persisted CPU utilization percentage for an enrolled witness node.\n")
		b.WriteString("# TYPE vigil_node_cpu_percent gauge\n")
		for _, nr := range nodeResources {
			fmt.Fprintf(&b, "vigil_node_cpu_percent{node=\"%s\"} %.2f\n", promEscapeLabel(nr.nodeID), nr.cpuPct)
		}
		b.WriteString("# HELP vigil_node_mem_percent Latest persisted memory utilization percentage for an enrolled witness node.\n")
		b.WriteString("# TYPE vigil_node_mem_percent gauge\n")
		for _, nr := range nodeResources {
			fmt.Fprintf(&b, "vigil_node_mem_percent{node=\"%s\"} %.2f\n", promEscapeLabel(nr.nodeID), nr.memPct)
		}
		b.WriteString("# HELP vigil_node_disk_percent Latest persisted root filesystem disk usage percentage for an enrolled witness node.\n")
		b.WriteString("# TYPE vigil_node_disk_percent gauge\n")
		for _, nr := range nodeResources {
			fmt.Fprintf(&b, "vigil_node_disk_percent{node=\"%s\"} %.2f\n", promEscapeLabel(nr.nodeID), nr.diskPct)
		}
	}
	writeGauge("vigil_llm_spend_usd_today", "Total LLM API spend in USD for the current UTC day.", fmt.Sprintf("%.6f", spendTodayUSD))

	return []byte(b.String())
}
