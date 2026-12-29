package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

type spyR6Store struct {
	*store.MemoryStore
	upsertVulnCalls        atomic.Int32
	getNodeSnapshotCalls   atomic.Int32
	listLatestSnapCalls    atomic.Int32
	countIncidentsCalls    atomic.Int32
	mu                     sync.Mutex
	listVulnStatusRequests []string
}

func (s *spyR6Store) UpsertVuln(ctx context.Context, v *core.VulnFinding) error {
	s.upsertVulnCalls.Add(1)
	return s.MemoryStore.UpsertVuln(ctx, v)
}

func (s *spyR6Store) GetNodeSnapshot(ctx context.Context, nodeID string) (*core.NodeSnapshot, error) {
	s.getNodeSnapshotCalls.Add(1)
	return s.MemoryStore.GetNodeSnapshot(ctx, nodeID)
}

func (s *spyR6Store) ListLatestNodeSnapshots(ctx context.Context) (map[string]core.NodeSnapshot, error) {
	s.listLatestSnapCalls.Add(1)
	return s.MemoryStore.ListLatestNodeSnapshots(ctx)
}

func (s *spyR6Store) CountIncidentsByStatus(ctx context.Context) (map[string]int, error) {
	s.countIncidentsCalls.Add(1)
	return s.MemoryStore.CountIncidentsByStatus(ctx)
}

func (s *spyR6Store) ListVulns(ctx context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	s.mu.Lock()
	s.listVulnStatusRequests = append(s.listVulnStatusRequests, status)
	s.mu.Unlock()
	return s.MemoryStore.ListVulns(ctx, nodeID, status)
}

type spyR7Store struct {
	*store.MemoryStore
	countCriticalCalls atomic.Int32
	listIncidentCalls  atomic.Int32
	setCloudCalls      atomic.Int32

	mu                   sync.Mutex
	lastIncidentFilter   core.IncidentFilter
	incidentFilters      []core.IncidentFilter
	lastSetCloudNodeID   string
	lastSetCloudProvider string
	lastSetCloudInstance string
}

func (s *spyR7Store) CountOpenCriticalIncidents(ctx context.Context) (int, error) {
	s.countCriticalCalls.Add(1)
	return s.MemoryStore.CountOpenCriticalIncidents(ctx)
}

func (s *spyR7Store) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	s.listIncidentCalls.Add(1)
	s.mu.Lock()
	s.lastIncidentFilter = filter
	s.incidentFilters = append(s.incidentFilters, filter)
	s.mu.Unlock()
	return s.MemoryStore.ListIncidents(ctx, filter)
}

func (s *spyR7Store) SetNodeCloudBinding(ctx context.Context, nodeID, provider, instanceID string) error {
	s.setCloudCalls.Add(1)
	s.mu.Lock()
	s.lastSetCloudNodeID = nodeID
	s.lastSetCloudProvider = provider
	s.lastSetCloudInstance = instanceID
	s.mu.Unlock()
	return s.MemoryStore.SetNodeCloudBinding(ctx, nodeID, provider, instanceID)
}

func TestGraphOverviewUsesBatchSnapshotsAndScopedVulns(t *testing.T) {
	ctx := context.Background()
	spy := &spyR6Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	for _, nid := range []string{"remote-1", "remote-2", "remote-3"} {
		_ = spy.UpsertNode(ctx, &core.NodeInfo{
			ID:            nid,
			Name:          nid,
			Status:        core.NodeStatusOnline,
			LastHeartbeat: now,
			UpdatedAt:     now,
		})
		_ = spy.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
			NodeID: nid,
			Services: []core.ServiceStatus{
				{Name: "nginx.service", Kind: "systemd", State: "active", Active: true, Healthy: true, UpdatedAt: now},
				{Name: "sshd.service", Kind: "systemd", State: "active", Active: true, Healthy: true, UpdatedAt: now},
			},
			Ports: []core.PortExposure{
				{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, ProcessName: "nginx", Service: "nginx.service"},
			},
			CollectedAt: now,
		})
	}
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-open-1", NodeID: "remote-1", CVE: "CVE-2026-1111", Pkg: "openssl", Service: "nginx.service", Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-fixed-1", NodeID: "remote-2", CVE: "CVE-2026-2222", Pkg: "curl", Service: "nginx.service", Status: core.VulnStatusFixed,
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-local"
	cfg.Web.AuthToken = "graph-batch-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/graph", "graph-batch-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph = %d, want 200", resp.StatusCode)
	}
	var ov graphOverviewResponse
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatalf("decode graph overview: %v", err)
	}

	if got := spy.getNodeSnapshotCalls.Load(); got != 0 {
		t.Fatalf("expected 0 N+1 GetNodeSnapshot calls during /api/graph, got %d", got)
	}
	if got := spy.listLatestSnapCalls.Load(); got != 1 {
		t.Fatalf("expected 1 ListLatestNodeSnapshots call during /api/graph, got %d", got)
	}

	spy.mu.Lock()
	statuses := append([]string(nil), spy.listVulnStatusRequests...)
	spy.mu.Unlock()
	if len(statuses) == 0 {
		t.Fatalf("expected scoped ListVulns calls")
	}
	for _, stVal := range statuses {
		if stVal == "" {
			t.Fatalf("ListVulns called with unbounded empty status in /api/graph: %v", statuses)
		}
	}

	remoteCount := 0
	for _, n := range ov.Nodes {
		if strings.HasPrefix(n.ID, "remote-") {
			remoteCount++
			if n.ServicesCount != 2 || n.ExposedPortsCount != 1 {
				t.Fatalf("node %s snapshot mismatch: services=%d exposed=%d", n.ID, n.ServicesCount, n.ExposedPortsCount)
			}
		}
	}
	if remoteCount != 3 {
		t.Fatalf("expected 3 remote nodes in graph overview, got %d", remoteCount)
	}
}

func TestGraphNodeScopedByNodeIDPreventsNoisyNodeEviction(t *testing.T) {
	ctx := context.Background()
	spy := &spyR7Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	for _, nid := range []string{"noisy-node", "quiet-node"} {
		_ = spy.UpsertNode(ctx, &core.NodeInfo{
			ID:            nid,
			Name:          nid,
			Status:        core.NodeStatusOnline,
			LastHeartbeat: now,
			UpdatedAt:     now,
		})
	}

	// Seed an older incident and action on quiet-node.
	oldTS := now.Add(-2 * time.Hour)
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID:        "quiet-inc-1",
		NodeID:    "quiet-node",
		Source:    "intrusion",
		Title:     "SSH brute-force on quiet-node",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		CreatedAt: oldTS,
		UpdatedAt: oldTS,
	})
	_ = spy.SaveAction(ctx, &core.ActionRecord{
		ID:         "quiet-act-1",
		IncidentID: "quiet-inc-1",
		NodeID:     "quiet-node",
		ActionType: "block_ip",
		Target:     "203.0.113.55",
		Status:     core.ActionStatusApplied,
		CreatedAt:  oldTS,
	})

	// Flood noisy-node with 600 newer incidents so any unscoped Limit<=500 query would evict quiet-node.
	for i := 0; i < 600; i++ {
		ts := now.Add(-time.Hour + time.Duration(i)*time.Second)
		_ = spy.SaveIncident(ctx, &core.Incident{
			ID:        fmt.Sprintf("noisy-inc-%04d", i),
			NodeID:    "noisy-node",
			Source:    "ddos",
			Title:     fmt.Sprintf("Noisy spike %d", i),
			Severity:  core.SeverityWarn,
			Status:    core.IncidentStatusOpen,
			CreatedAt: ts,
			UpdatedAt: ts,
		})
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r7-graph-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/graph/quiet-node", "r7-graph-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph/quiet-node = %d, want 200", resp.StatusCode)
	}
	var detail graphNodeDetailResponse
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("decode graph detail: %v", err)
	}
	if detail.Node.OpenIncidentsCount != 1 {
		t.Fatalf("quiet-node OpenIncidentsCount = %d, want 1 (noisy-node must not evict quiet-node)", detail.Node.OpenIncidentsCount)
	}
	if detail.Node.MitigatedActions != 1 {
		t.Fatalf("quiet-node MitigatedActions = %d, want 1", detail.Node.MitigatedActions)
	}
	if len(detail.OpenRisks) != 1 || detail.OpenRisks[0].IncidentID != "quiet-inc-1" {
		t.Fatalf("expected quiet-inc-1 in OpenRisks, got %+v", detail.OpenRisks)
	}

	spy.mu.Lock()
	filter := spy.lastIncidentFilter
	spy.mu.Unlock()
	if filter.NodeID != "quiet-node" {
		t.Fatalf("ListIncidents filter.NodeID = %q, want quiet-node", filter.NodeID)
	}
	if filter.Limit != 500 {
		t.Fatalf("ListIncidents filter.Limit = %d, want 500", filter.Limit)
	}
}
