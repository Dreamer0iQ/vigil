package web

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
)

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
	if !cfg.Web.MetricsPublic && !s.checkAuthWithRateLimit(w, r) {
		return
	}

	ctx := r.Context()

	dbUp := 1
	if s.deps.Store != nil {
		if pinger, ok := s.deps.Store.(interface{ Ping(context.Context) error }); ok {
			pCtx, pCancel := context.WithTimeout(ctx, 2*time.Second)
			if err := pinger.Ping(pCtx); err != nil {
				dbUp = 0
			}
			pCancel()
		}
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
		if vulns, err := s.deps.Store.ListVulns(ctx, "", core.VulnStatusOpen); err == nil {
			vulnsOpen = len(vulns)
			for _, v := range vulns {
				if v.KEV {
					vulnsKEV++
				}
				if v.KEV || v.Exposed || v.CVSS >= 7.0 {
					vulnsActionable++
				}
			}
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
	writeGauge("vigil_db_up", "Whether the PostgreSQL backing store is reachable (1 = reachable, 0 = unreachable).", fmt.Sprintf("%d", dbUp))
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

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
