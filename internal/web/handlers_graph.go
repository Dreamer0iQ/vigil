package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

const hostServiceID = "svc:__host__"

// isIPOrCIDRTarget reports whether target is a raw IP address, CIDR prefix, or IP:port literal.
// Attacker IPs/CIDRs banned by firewall actions must attach to host/firewall instead of becoming monitored services.
func isIPOrCIDRTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		t = strings.TrimSpace(t[1 : len(t)-1])
	}
	if _, err := netip.ParseAddr(t); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(t); err == nil {
		return true
	}
	if host, _, err := net.SplitHostPort(t); err == nil {
		if _, err := netip.ParseAddr(host); err == nil {
			return true
		}
	}
	return false
}

func isNonServiceActionTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return true
	}
	if strings.Contains(t, "/tcp") || strings.Contains(t, "/udp") {
		return true
	}
	return isIPOrCIDRTarget(t)
}

type graphNodeSummary struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	Status               string    `json:"status"`
	IsLocal              bool      `json:"is_local"`
	LastHeartbeat        time.Time `json:"last_heartbeat"`
	LastMonitoredAt      time.Time `json:"last_monitored_at"`
	UptimeSec            int64     `json:"uptime_sec"`
	PubKeyFP             string    `json:"pubkey_fp,omitempty"`
	RemoteAddr           string    `json:"remote_addr,omitempty"`
	CloudProvider        string    `json:"cloud_provider,omitempty"`
	CloudInstanceID      string    `json:"cloud_instance_id,omitempty"`
	ServicesCount        int       `json:"services_count"`
	ExposedPortsCount    int       `json:"exposed_ports_count"`
	OpenIncidentsCount   int       `json:"open_incidents_count"`
	CriticalIncidents    int       `json:"critical_incidents_count"`
	ClosedIncidentsCount int       `json:"closed_incidents_count"`
	MitigatedActions     int       `json:"mitigated_actions_count"`
	OpenVulnsCount       int       `json:"open_vulns_count"`
	QuarantinedVulns     int       `json:"quarantined_vulns_count"`
	RecentClosures       []string  `json:"recent_closures,omitempty"`
}

type graphHubInfo struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Role            string    `json:"role"`
	DBEngine        string    `json:"db_engine"`
	ProviderPreset  string    `json:"provider_preset"`
	Model           string    `json:"model"`
	HubURL          string    `json:"hub_url,omitempty"`
	AgentPaused     bool      `json:"agent_paused"`
	LastMonitoredAt time.Time `json:"last_monitored_at"`
}

type graphTotals struct {
	NodesTotal     int `json:"nodes_total"`
	NodesOnline    int `json:"nodes_online"`
	NodesTampered  int `json:"nodes_tampered"`
	ServicesTotal  int `json:"services_total"`
	ClosedTotal    int `json:"closed_total"`
	OpenRisksTotal int `json:"open_risks_total"`
}

type graphOverviewResponse struct {
	Hub    graphHubInfo       `json:"hub"`
	Nodes  []graphNodeSummary `json:"nodes"`
	Totals graphTotals        `json:"totals"`
}

type graphServiceItem struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Kind            string    `json:"kind"`
	State           string    `json:"state"`
	Active          bool      `json:"active"`
	Healthy         bool      `json:"healthy"`
	Restarts        int       `json:"restarts"`
	User            string    `json:"user,omitempty"`
	WorkingDir      string    `json:"working_dir,omitempty"`
	Image           string    `json:"image,omitempty"`
	Exposed         bool      `json:"exposed"`
	Ports           []int     `json:"ports,omitempty"`
	ProxyFlags      []string  `json:"proxy_flags,omitempty"`
	LastMonitoredAt time.Time `json:"last_monitored_at"`
}

type graphMitigationItem struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"` // action | incident | vuln
	ActionType    string     `json:"action_type"`
	Target        string     `json:"target"`
	Status        string     `json:"status"`
	Summary       string     `json:"summary"`
	Timestamp     time.Time  `json:"timestamp"`
	IncidentID    string     `json:"incident_id,omitempty"`
	CanUndo       bool       `json:"can_undo,omitempty"`
	UndoExpiresAt *time.Time `json:"undo_expires_at,omitempty"`
	KEV           bool       `json:"kev,omitempty"`
	ServiceID     string     `json:"service_id,omitempty"`
}

type graphRiskItem struct {
	ID                string    `json:"id"`
	Kind              string    `json:"kind"` // incident | vuln
	Severity          string    `json:"severity"`
	Verdict           string    `json:"verdict,omitempty"`
	Title             string    `json:"title"`
	Target            string    `json:"target"`
	RecommendedAction string    `json:"recommended_action,omitempty"`
	Timestamp         time.Time `json:"timestamp"`
	IncidentID        string    `json:"incident_id,omitempty"`
	KEV               bool      `json:"kev,omitempty"`
	PatchAvailable    bool      `json:"patch_available,omitempty"`
	ServiceID         string    `json:"service_id,omitempty"`
}

type graphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Kind  string `json:"kind"` // monitor | closed | risk
	Label string `json:"label,omitempty"`
}

type graphNodeDetailResponse struct {
	HubName     string                `json:"hub_name"`
	Node        graphNodeSummary      `json:"node"`
	Services    []graphServiceItem    `json:"services"`
	Ports       []core.PortExposure   `json:"ports"`
	Mitigations []graphMitigationItem `json:"mitigations"`
	OpenRisks   []graphRiskItem       `json:"open_risks"`
	Edges       []graphEdge           `json:"edges"`
}

func (s *Server) collectKnownNodes(ctx context.Context) (string, map[string]core.NodeInfo) {
	s.cfgMu.RLock()
	localName := s.deps.Config.NodeName
	s.cfgMu.RUnlock()
	if strings.TrimSpace(localName) == "" {
		localName = "local"
	}

	collected := s.collectNodes(ctx)
	known := make(map[string]core.NodeInfo, len(collected)+1)
	for _, n := range collected {
		if n.ID == "" {
			continue
		}
		known[n.ID] = n
	}

	// Ensure local node always appears in graph topology.
	if _, ok := known[localName]; !ok {
		known[localName] = core.NodeInfo{
			ID:            localName,
			Name:          localName,
			Status:        core.NodeStatusOnline,
			LastHeartbeat: time.Now().UTC(),
			UpdatedAt:     time.Now().UTC(),
		}
	}
	return localName, known
}

func latestTime(times ...time.Time) time.Time {
	var best time.Time
	for _, t := range times {
		if !t.IsZero() && t.After(best) {
			best = t
		}
	}
	return best
}

func isClosedIncidentStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.IncidentStatusResolved, core.IncidentStatusContained, core.IncidentStatusMuted, core.IncidentStatusIgnored:
		return true
	default:
		return false
	}
}

func matchNodeID(itemNodeID, targetID, localName string, isLocal bool) bool {
	id := strings.TrimSpace(itemNodeID)
	if id == targetID {
		return true
	}
	if isLocal && (id == "" || id == "local" || id == localName) {
		return true
	}
	return false
}

func graphBucketNodeID(itemNodeID, localName string) string {
	id := strings.TrimSpace(itemNodeID)
	if id == "" || id == "local" || id == localName {
		return localName
	}
	return id
}

func (s *Server) buildNodeSummary(
	ctx context.Context,
	n core.NodeInfo,
	localName string,
	incidents []core.Incident,
	actions []core.ActionRecord,
	vulns []core.VulnFinding,
	localServices []core.ServiceStatus,
	localPorts []core.PortExposure,
	remoteSnap *core.NodeSnapshot,
) graphNodeSummary {
	isLocal := n.ID == localName || n.Name == localName
	sum := graphNodeSummary{
		ID:              n.ID,
		Name:            n.Name,
		Status:          n.Status,
		IsLocal:         isLocal,
		LastHeartbeat:   n.LastHeartbeat,
		LastMonitoredAt: latestTime(n.LastHeartbeat, n.UpdatedAt),
		UptimeSec:       n.UptimeSec,
		PubKeyFP:        n.PubKeyFP,
		RemoteAddr:      n.RemoteAddr,
		CloudProvider:   n.CloudProvider,
		CloudInstanceID: n.CloudInstanceID,
	}
	if sum.Name == "" {
		sum.Name = sum.ID
	}
	if sum.Status == "" {
		sum.Status = core.NodeStatusOnline
	}

	if isLocal {
		sum.ServicesCount = len(localServices)
		for _, sv := range localServices {
			sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, sv.UpdatedAt)
		}
		for _, p := range localPorts {
			if p.Public {
				sum.ExposedPortsCount++
			}
		}
		if s.deps.SurvivalFn != nil {
			m := s.deps.SurvivalFn(ctx)
			sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, m.Timestamp)
		}
	} else if remoteSnap != nil {
		sum.ServicesCount = len(remoteSnap.Services)
		sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, remoteSnap.CollectedAt)
		for _, sv := range remoteSnap.Services {
			sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, sv.UpdatedAt)
		}
		for _, p := range remoteSnap.Ports {
			if p.Public {
				sum.ExposedPortsCount++
			}
		}
	}

	svcSet := make(map[string]struct{})
	var recent []string
	addRecent := func(label string) {
		label = strings.TrimSpace(label)
		if label == "" || len(recent) >= 3 {
			return
		}
		for _, existing := range recent {
			if existing == label {
				return
			}
		}
		recent = append(recent, label)
	}

	for _, inc := range incidents {
		if !matchNodeID(inc.NodeID, n.ID, localName, isLocal) {
			continue
		}
		sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, inc.UpdatedAt, inc.CreatedAt)
		if isClosedIncidentStatus(inc.Status) {
			sum.ClosedIncidentsCount++
			addRecent(string(inc.Status) + ": " + truncateLabel(inc.Title, 44))
		} else {
			sum.OpenIncidentsCount++
			if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
				sum.CriticalIncidents++
			}
		}
	}

	for _, a := range actions {
		if !matchNodeID(a.NodeID, n.ID, localName, isLocal) {
			continue
		}
		sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, a.CreatedAt)
		if a.Status == core.ActionStatusApplied || a.Status == core.ActionStatusConfirmed {
			sum.MitigatedActions++
			addRecent(a.ActionType + " → " + truncateLabel(a.Target, 28))
		}
		if !isLocal && !isNonServiceActionTarget(a.Target) {
			svcSet[a.Target] = struct{}{}
		}
	}

	for _, v := range vulns {
		if !matchNodeID(v.NodeID, n.ID, localName, isLocal) {
			continue
		}
		sum.LastMonitoredAt = latestTime(sum.LastMonitoredAt, v.UpdatedAt, v.DetectedAt)
		if v.Service != "" && v.Service != "system" && !isIPOrCIDRTarget(v.Service) && !isLocal {
			svcSet[v.Service] = struct{}{}
		}
		switch v.Status {
		case core.VulnStatusQuarantined, core.VulnStatusFixed:
			sum.QuarantinedVulns++
			addRecent(v.Status + ": " + v.CVE + " (" + truncateLabel(v.Service, 22) + ")")
		case core.VulnStatusOpen, "":
			sum.OpenVulnsCount++
		}
	}

	if !isLocal && sum.ServicesCount == 0 {
		sum.ServicesCount = len(svcSet)
	}
	sum.RecentClosures = recent
	return sum
}

func truncateLabel(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	r := []rune(s)
	if len(r) <= maxRunes || maxRunes <= 3 {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

const graphBackingLimit = 500

func (s *Server) loadGraphBackingData(ctx context.Context, nodeID string) ([]core.Incident, []core.ActionRecord, []core.VulnFinding, []core.ServiceStatus, []core.PortExposure) {
	var (
		incidents     []core.Incident
		actions       []core.ActionRecord
		vulns         []core.VulnFinding
		localServices []core.ServiceStatus
		localPorts    []core.PortExposure
	)
	if s.deps.Store != nil {
		if list, err := s.deps.Store.ListIncidents(ctx, core.IncidentFilter{NodeID: nodeID, Limit: graphBackingLimit}); err == nil {
			incidents = list
		}
		if list, err := s.deps.Store.ListActions(ctx, "", nodeID, graphBackingLimit); err == nil {
			actions = list
		}
		if list, err := s.deps.Store.ListVulns(ctx, nodeID, core.VulnStatusOpen); err == nil {
			vulns = append(vulns, list...)
		}
		if list, err := s.deps.Store.ListVulns(ctx, nodeID, core.VulnStatusQuarantined); err == nil {
			vulns = append(vulns, list...)
		}
	}
	if s.deps.ServicesFn != nil {
		localServices = s.deps.ServicesFn(ctx)
	}
	if s.deps.PortsFn != nil {
		localPorts = s.deps.PortsFn(ctx)
	}
	return incidents, actions, vulns, localServices, localPorts
}

func (s *Server) handleGraphOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	localName, known := s.collectKnownNodes(ctx)
	incidents, actions, vulns, localServices, localPorts := s.loadGraphBackingData(ctx, "")

	var snapshots map[string]core.NodeSnapshot
	if s.deps.Store != nil {
		if snaps, err := s.deps.Store.ListLatestNodeSnapshots(ctx); err == nil {
			snapshots = snaps
		}
	}

	// Partition backing slices by normalized node_id in O(I+A+V) to avoid O(N*(I+A+V)) scans.
	incByNode := make(map[string][]core.Incident, len(known))
	for _, inc := range incidents {
		k := graphBucketNodeID(inc.NodeID, localName)
		incByNode[k] = append(incByNode[k], inc)
	}
	actByNode := make(map[string][]core.ActionRecord, len(known))
	for _, a := range actions {
		k := graphBucketNodeID(a.NodeID, localName)
		actByNode[k] = append(actByNode[k], a)
	}
	vulnByNode := make(map[string][]core.VulnFinding, len(known))
	for _, v := range vulns {
		k := graphBucketNodeID(v.NodeID, localName)
		vulnByNode[k] = append(vulnByNode[k], v)
	}

	nodes := make([]graphNodeSummary, 0, len(known))
	var totals graphTotals
	var hubLastMon time.Time
	for _, n := range known {
		var snapPtr *core.NodeSnapshot
		if snap, ok := snapshots[n.ID]; ok {
			snapCopy := snap
			snapPtr = &snapCopy
		}
		nodeIncs := incByNode[n.ID]
		nodeActs := actByNode[n.ID]
		nodeVulns := vulnByNode[n.ID]
		if n.ID != localName && n.Name == localName {
			nodeIncs = append(append([]core.Incident(nil), nodeIncs...), incByNode[localName]...)
			nodeActs = append(append([]core.ActionRecord(nil), nodeActs...), actByNode[localName]...)
			nodeVulns = append(append([]core.VulnFinding(nil), nodeVulns...), vulnByNode[localName]...)
		}
		ns := s.buildNodeSummary(ctx, n, localName, nodeIncs, nodeActs, nodeVulns, localServices, localPorts, snapPtr)
		nodes = append(nodes, ns)
		totals.NodesTotal++
		if ns.Status == core.NodeStatusOnline {
			totals.NodesOnline++
		}
		if ns.Status == core.NodeStatusTampered {
			totals.NodesTampered++
		}
		totals.ServicesTotal += ns.ServicesCount
		totals.ClosedTotal += ns.ClosedIncidentsCount + ns.MitigatedActions + ns.QuarantinedVulns
		totals.OpenRisksTotal += ns.OpenIncidentsCount + ns.OpenVulnsCount
		hubLastMon = latestTime(hubLastMon, ns.LastMonitoredAt)
	}

	// Sort: local node first, tampered next, then alphabetical.
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].IsLocal != nodes[j].IsLocal {
			return nodes[i].IsLocal
		}
		if (nodes[i].Status == core.NodeStatusTampered) != (nodes[j].Status == core.NodeStatusTampered) {
			return nodes[i].Status == core.NodeStatusTampered
		}
		return nodes[i].Name < nodes[j].Name
	})

	cfg := s.snapshotConfig()
	dbEngine := "PostgreSQL 16"
	switch cfg.EffectiveDBDriver() {
	case "sqlite":
		dbEngine = "SQLite (WAL)"
	case "postgres":
		dbEngine = "PostgreSQL 16"
	case "":
		dbEngine = "None"
	}

	paused := false
	if s.deps.AgentEngine != nil {
		paused = s.deps.AgentEngine.IsPaused()
	}

	writeJSON(w, http.StatusOK, graphOverviewResponse{
		Hub: graphHubInfo{
			ID:              localName,
			Name:            localName,
			Role:            string(cfg.Role),
			DBEngine:        dbEngine,
			ProviderPreset:  cfg.Provider.Preset,
			Model:           cfg.Provider.Model,
			HubURL:          cfg.Hub.URL,
			AgentPaused:     paused,
			LastMonitoredAt: hubLastMon,
		},
		Nodes:  nodes,
		Totals: totals,
	})
}

func (s *Server) handleGraphNode(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing node id")
		return
	}

	ctx := r.Context()
	localName, known := s.collectKnownNodes(ctx)
	nodeInfo, ok := known[id]
	if !ok {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}

	incidents, actions, vulns, localServices, localPorts := s.loadGraphBackingData(ctx, id)
	isLocalNode := nodeInfo.ID == localName || nodeInfo.Name == localName
	var remoteSnap *core.NodeSnapshot
	if !isLocalNode && s.deps.Store != nil {
		if snap, err := s.deps.Store.GetNodeSnapshot(ctx, id); err == nil && snap != nil {
			remoteSnap = snap
		}
	}
	summary := s.buildNodeSummary(ctx, nodeInfo, localName, incidents, actions, vulns, localServices, localPorts, remoteSnap)
	isLocal := summary.IsLocal

	// Build service list with explicit last_monitored_at timestamps.
	services := make([]graphServiceItem, 0)
	svcIndex := make(map[string]int)
	addOrGetSvc := func(name, kind, state string, active, healthy bool, ts time.Time) int {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			return -1
		}
		if idx, exists := svcIndex[key]; exists {
			services[idx].LastMonitoredAt = latestTime(services[idx].LastMonitoredAt, ts)
			return idx
		}
		item := graphServiceItem{
			ID:              "svc:" + key,
			Name:            strings.TrimSpace(name),
			Kind:            kind,
			State:           state,
			Active:          active,
			Healthy:         healthy,
			LastMonitoredAt: ts,
		}
		if item.LastMonitoredAt.IsZero() {
			item.LastMonitoredAt = summary.LastMonitoredAt
		}
		idx := len(services)
		services = append(services, item)
		svcIndex[key] = idx
		return idx
	}

	var nodeServices []core.ServiceStatus
	var nodePorts []core.PortExposure
	if isLocal {
		nodeServices = localServices
		nodePorts = localPorts
	} else if remoteSnap != nil {
		nodeServices = remoteSnap.Services
		nodePorts = remoteSnap.Ports
	}

	for _, sv := range nodeServices {
		idx := addOrGetSvc(sv.Name, sv.Kind, sv.State, sv.Active, sv.Healthy, sv.UpdatedAt)
		if idx >= 0 {
			services[idx].Restarts = sv.Restarts
			services[idx].User = sv.User
			services[idx].WorkingDir = sv.WorkingDir
			services[idx].Image = sv.Image
		}
	}
	for _, p := range nodePorts {
		svcName := p.Service
		if svcName == "" {
			svcName = p.ProcessName
		}
		idx := addOrGetSvc(svcName, "process", "listening", true, true, summary.LastMonitoredAt)
		if idx >= 0 {
			if p.Public {
				services[idx].Exposed = true
			}
			services[idx].Ports = append(services[idx].Ports, p.Port)
			if p.IsProxy {
				services[idx].ProxyFlags = append(services[idx].ProxyFlags, "PROXY")
			}
			if p.OpenProxy {
				services[idx].ProxyFlags = append(services[idx].ProxyFlags, "OPEN")
			}
			if p.LoopbackSSRF {
				services[idx].ProxyFlags = append(services[idx].ProxyFlags, "SSRF")
			}
		}
	}

	// Ensure services referenced in node vulns/actions/incidents appear for remote nodes too.
	findMatchingServiceID := func(haystack string) string {
		h := strings.ToLower(strings.TrimSpace(haystack))
		if h == "" {
			return ""
		}
		for _, sv := range services {
			base := strings.ToLower(strings.TrimSuffix(sv.Name, ".service"))
			if base != "" && strings.Contains(h, base) {
				return sv.ID
			}
		}
		return ""
	}

	var mitigations []graphMitigationItem
	var openRisks []graphRiskItem

	for _, v := range vulns {
		if !matchNodeID(v.NodeID, id, localName, isLocal) {
			continue
		}
		if v.Service != "" && v.Service != "system" && !isIPOrCIDRTarget(v.Service) {
			ts := latestTime(v.UpdatedAt, v.DetectedAt)
			idx := addOrGetSvc(v.Service, "service", "monitored", v.Status != core.VulnStatusQuarantined, v.Status != core.VulnStatusOpen, ts)
			if idx >= 0 && v.Exposed {
				services[idx].Exposed = true
			}
		}
	}

	now := time.Now().UTC()
	for _, a := range actions {
		if !matchNodeID(a.NodeID, id, localName, isLocal) {
			continue
		}
		svcID := ""
		if isIPOrCIDRTarget(a.Target) {
			svcID = hostServiceID
		} else {
			if !isLocal && !isNonServiceActionTarget(a.Target) {
				addOrGetSvc(a.Target, "service", "monitored", true, true, a.CreatedAt)
			}
			svcID = findMatchingServiceID(a.Target)
			if svcID == "" && isNonServiceActionTarget(a.Target) {
				svcID = hostServiceID
			}
		}
		canUndo := policy.CanUndoAction(a, now)
		mitigations = append(mitigations, graphMitigationItem{
			ID:            "act:" + a.ID,
			Kind:          "action",
			ActionType:    a.ActionType,
			Target:        a.Target,
			Status:        a.Status,
			Summary:       a.ActionType + " → " + a.Target,
			Timestamp:     a.CreatedAt,
			IncidentID:    a.IncidentID,
			CanUndo:       canUndo,
			UndoExpiresAt: a.UndoExpiresAt,
			ServiceID:     svcID,
		})
	}

	for _, inc := range incidents {
		if !matchNodeID(inc.NodeID, id, localName, isLocal) {
			continue
		}
		ts := latestTime(inc.UpdatedAt, inc.CreatedAt)
		svcID := findMatchingServiceID(inc.Title + " " + inc.Summary + " " + inc.Evidence)
		if svcID == "" && isIPOrCIDRTarget(inc.Source) {
			svcID = hostServiceID
		}
		if isClosedIncidentStatus(inc.Status) {
			mitigations = append(mitigations, graphMitigationItem{
				ID:         "inc:" + inc.ID,
				Kind:       "incident",
				ActionType: string(inc.RecommendedAction),
				Target:     inc.Source,
				Status:     inc.Status,
				Summary:    inc.Title,
				Timestamp:  ts,
				IncidentID: inc.ID,
				ServiceID:  svcID,
			})
		} else {
			openRisks = append(openRisks, graphRiskItem{
				ID:                "risk:" + inc.ID,
				Kind:              "incident",
				Severity:          string(inc.Severity),
				Verdict:           string(inc.Verdict),
				Title:             inc.Title,
				Target:            inc.Source,
				RecommendedAction: string(inc.RecommendedAction),
				Timestamp:         ts,
				IncidentID:        inc.ID,
				ServiceID:         svcID,
			})
		}
	}

	for _, v := range vulns {
		if !matchNodeID(v.NodeID, id, localName, isLocal) {
			continue
		}
		ts := latestTime(v.UpdatedAt, v.DetectedAt)
		svcID := findMatchingServiceID(v.Service + " " + v.Pkg)
		switch v.Status {
		case core.VulnStatusQuarantined, core.VulnStatusFixed:
			mitigations = append(mitigations, graphMitigationItem{
				ID:         "vuln:" + v.ID,
				Kind:       "vuln",
				ActionType: v.Status,
				Target:     v.Service,
				Status:     v.Status,
				Summary:    v.CVE + " (" + v.Pkg + ")",
				Timestamp:  ts,
				KEV:        v.KEV,
				ServiceID:  svcID,
			})
		case core.VulnStatusOpen, "":
			sev := string(core.SeverityWarn)
			if v.KEV || v.CVSS >= 9.0 {
				sev = string(core.SeverityCritical)
			} else if v.Exposed || v.CVSS >= 7.0 {
				sev = string(core.SeverityHigh)
			}
			openRisks = append(openRisks, graphRiskItem{
				ID:                "vrisk:" + v.ID,
				Kind:              "vuln",
				Severity:          sev,
				Title:             v.CVE + " — " + v.Pkg,
				Target:            v.Service,
				RecommendedAction: "quarantine",
				Timestamp:         ts,
				KEV:               v.KEV,
				PatchAvailable:    v.PatchAvailable,
				ServiceID:         svcID,
			})
		}
	}

	// Count attached outcomes per service before sorting/capping so active services are never dropped.
	attachedCounts := make(map[string]int)
	for _, m := range mitigations {
		if m.ServiceID != "" {
			attachedCounts[m.ServiceID]++
		}
	}
	for _, rk := range openRisks {
		if rk.ServiceID != "" {
			attachedCounts[rk.ServiceID]++
		}
	}

	// Sort services: attached risks/mitigations first, then exposed, then unhealthy/inactive, then name.
	sort.Slice(services, func(i, j int) bool {
		ai := attachedCounts[services[i].ID] > 0
		aj := attachedCounts[services[j].ID] > 0
		if ai != aj {
			return ai
		}
		if attachedCounts[services[i].ID] != attachedCounts[services[j].ID] {
			return attachedCounts[services[i].ID] > attachedCounts[services[j].ID]
		}
		if services[i].Exposed != services[j].Exposed {
			return services[i].Exposed
		}
		unhealthyI := !services[i].Active || !services[i].Healthy
		unhealthyJ := !services[j].Active || !services[j].Healthy
		if unhealthyI != unhealthyJ {
			return unhealthyI
		}
		return services[i].Name < services[j].Name
	})

	// Keep all attention services (attached outcomes, exposed, or unhealthy) plus up to 20 quiet services.
	const maxQuietServices = 20
	kept := make([]graphServiceItem, 0, len(services))
	quietKept := 0
	for _, sv := range services {
		isAttention := attachedCounts[sv.ID] > 0 || sv.Exposed || !sv.Active || !sv.Healthy
		if isAttention {
			kept = append(kept, sv)
			continue
		}
		if quietKept < maxQuietServices {
			kept = append(kept, sv)
			quietKept++
		}
	}
	services = kept

	keptSvcIDs := make(map[string]bool, len(services))
	for _, sv := range services {
		keptSvcIDs[sv.ID] = true
	}

	sort.Slice(mitigations, func(i, j int) bool {
		return mitigations[i].Timestamp.After(mitigations[j].Timestamp)
	})
	sort.Slice(openRisks, func(i, j int) bool {
		return openRisks[i].Timestamp.After(openRisks[j].Timestamp)
	})

	// Build explicit directed edges, ensuring no edge references a dropped service ID.
	edges := make([]graphEdge, 0, len(services)+len(mitigations)+len(openRisks))
	nodeKey := "node:" + summary.ID
	for _, sv := range services {
		edges = append(edges, graphEdge{From: nodeKey, To: sv.ID, Kind: "monitor", Label: sv.State})
	}
	for i := range mitigations {
		from := nodeKey
		if mitigations[i].ServiceID != "" && mitigations[i].ServiceID != hostServiceID {
			if keptSvcIDs[mitigations[i].ServiceID] {
				from = mitigations[i].ServiceID
			} else {
				mitigations[i].ServiceID = ""
			}
		}
		edges = append(edges, graphEdge{From: from, To: mitigations[i].ID, Kind: "closed", Label: mitigations[i].Status})
	}
	for i := range openRisks {
		from := nodeKey
		if openRisks[i].ServiceID != "" && openRisks[i].ServiceID != hostServiceID {
			if keptSvcIDs[openRisks[i].ServiceID] {
				from = openRisks[i].ServiceID
			} else {
				openRisks[i].ServiceID = ""
			}
		}
		edges = append(edges, graphEdge{From: from, To: openRisks[i].ID, Kind: "risk", Label: openRisks[i].Severity})
	}

	writeJSON(w, http.StatusOK, graphNodeDetailResponse{
		HubName:     localName,
		Node:        summary,
		Services:    services,
		Ports:       nodePorts,
		Mitigations: mitigations,
		OpenRisks:   openRisks,
		Edges:       edges,
	})
}
