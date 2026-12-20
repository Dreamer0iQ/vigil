package web

import (
	"bufio"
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

func TestOverviewUsesCountOpenCriticalIncidentsWithoutListingIncidents(t *testing.T) {
	ctx := context.Background()
	spy := &spyR7Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	seed := []core.Incident{
		{ID: "r7-open-crit", NodeID: "edge-1", Severity: core.SeverityCritical, Verdict: core.VerdictAttack, Status: core.IncidentStatusOpen, Title: "Crit", CreatedAt: now, UpdatedAt: now},
		{ID: "r7-res-comp", NodeID: "edge-1", Severity: core.SeverityHigh, Verdict: core.VerdictCompromise, Status: core.IncidentStatusResolving, Title: "Compromise", CreatedAt: now, UpdatedAt: now},
		{ID: "r7-open-warn", NodeID: "edge-1", Severity: core.SeverityWarn, Verdict: core.VerdictMisconfig, Status: core.IncidentStatusOpen, Title: "Warn", CreatedAt: now, UpdatedAt: now},
		{ID: "r7-closed-crit", NodeID: "edge-1", Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, Status: core.IncidentStatusResolved, Title: "Closed Crit", CreatedAt: now, UpdatedAt: now},
	}
	for i := range seed {
		if err := spy.SaveIncident(ctx, &seed[i]); err != nil {
			t.Fatalf("SaveIncident %d: %v", i, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r7-ov-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/overview", "r7-ov-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", resp.StatusCode)
	}

	var ov map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if got := int(ov["active_incidents"].(float64)); got != 3 {
		t.Fatalf("active_incidents = %d, want 3", got)
	}
	if got := int(ov["critical_incidents"].(float64)); got != 2 {
		t.Fatalf("critical_incidents = %d, want 2", got)
	}
	if got := spy.countCriticalCalls.Load(); got != 1 {
		t.Fatalf("CountOpenCriticalIncidents calls = %d, want 1", got)
	}
	if got := spy.listIncidentCalls.Load(); got != 0 {
		t.Fatalf("ListIncidents calls during /api/overview = %d, want 0 (must use SQL count)", got)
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

func TestSSEConnectionCapReturns429AndReclaimsSlots(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r7-sse-tok"
	b := bus.New()
	srv := New(Deps{
		Config:   cfg,
		EventBus: b,
	})
	srv.maxSSEClients = 2
	srv.keepaliveEvery = 5 * time.Second
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	openSSE := func() (context.CancelFunc, *http.Response) {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
		if err != nil {
			t.Fatalf("new SSE req: %v", err)
		}
		req.Header.Set("Authorization", "Bearer r7-sse-tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("do SSE req: %v", err)
		}
		if resp.StatusCode == http.StatusOK {
			// Wait for initial "event: ready" line so handler has definitely registered the slot.
			br := bufio.NewReader(resp.Body)
			line, rErr := br.ReadString('\n')
			if rErr != nil || !strings.Contains(line, "event: ready") {
				resp.Body.Close()
				cancel()
				t.Fatalf("expected event: ready, got %q (err=%v)", line, rErr)
			}
		}
		return cancel, resp
	}

	cancel1, resp1 := openSSE()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 1 status = %d, want 200", resp1.StatusCode)
	}
	cancel2, resp2 := openSSE()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 2 status = %d, want 200", resp2.StatusCode)
	}

	// Third concurrent SSE client must be rejected with HTTP 429 + Retry-After.
	resp3 := doReq(t, http.MethodGet, ts.URL+"/api/stream", "r7-sse-tok", nil)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("SSE client 3 status = %d, want 429", resp3.StatusCode)
	}
	if resp3.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 SSE response")
	}

	// Disconnect client 1 and verify slot is reclaimed.
	cancel1()
	resp1.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for srv.sseClients.Load() >= 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := srv.sseClients.Load(); got != 1 {
		t.Fatalf("expected sseClients to drop to 1 after disconnect, got %d", got)
	}

	cancel4, resp4 := openSSE()
	if resp4.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 4 after slot release status = %d, want 200", resp4.StatusCode)
	}

	cancel2()
	resp2.Body.Close()
	cancel4()
	resp4.Body.Close()
}

type r7FakeCloud struct {
	name string
}

func (f *r7FakeCloud) ProviderName() string                                    { return f.name }
func (f *r7FakeCloud) FirewallLock(context.Context, core.NodeInfo) error       { return nil }
func (f *r7FakeCloud) Snapshot(context.Context, core.NodeInfo) (string, error) { return "snap-r7", nil }
func (f *r7FakeCloud) PowerOff(context.Context, core.NodeInfo) error           { return nil }
func (f *r7FakeCloud) Suspend(context.Context, core.NodeInfo) error            { return nil }

func TestNodeCloudBindingEndpoint(t *testing.T) {
	ctx := context.Background()
	spy := &spyR7Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	_ = spy.UpsertNode(ctx, &core.NodeInfo{
		ID:            "edge-cloud-1",
		Name:          "edge-cloud-1",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: now,
		UpdatedAt:     now,
	})

	fakeCloud := &r7FakeCloud{name: "hetzner"}
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r7-cloud-tok"
	srv := New(Deps{
		Config:          cfg,
		Store:           spy,
		EventBus:        bus.New(),
		CloudController: fakeCloud,
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated must fail with 401.
	r := doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-cloud-1/cloud", "", map[string]string{
		"provider":    "hetzner",
		"instance_id": "424242",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /api/nodes/{id}/cloud = %d, want 401", r.StatusCode)
	}

	// 2. Authenticated POST binds cloud provider + instance_id via Store.SetNodeCloudBinding.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-cloud-1/cloud", "r7-cloud-tok", map[string]string{
		"provider":    "hetzner",
		"instance_id": "424242",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/nodes/edge-cloud-1/cloud bind = %d, want 200", r.StatusCode)
	}
	var bindResp struct {
		OK   bool          `json:"ok"`
		Node core.NodeInfo `json:"node"`
	}
	if err := json.NewDecoder(r.Body).Decode(&bindResp); err != nil {
		t.Fatalf("decode bind response: %v", err)
	}
	r.Body.Close()
	if !bindResp.OK || bindResp.Node.CloudProvider != "hetzner" || bindResp.Node.CloudInstanceID != "424242" {
		t.Fatalf("unexpected bind response: %+v", bindResp)
	}
	if spy.setCloudCalls.Load() != 1 {
		t.Fatalf("expected 1 SetNodeCloudBinding call, got %d", spy.setCloudCalls.Load())
	}

	// 3. PUT alias updates binding using cloud_provider/cloud_instance_id keys.
	r = doReq(t, http.MethodPut, ts.URL+"/api/nodes/edge-cloud-1/cloud", "r7-cloud-tok", map[string]string{
		"cloud_provider":    "proxmox",
		"cloud_instance_id": "pve1/qemu/109",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/nodes/edge-cloud-1/cloud = %d, want 200", r.StatusCode)
	}
	stored, err := spy.GetNode(ctx, "edge-cloud-1")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if stored.CloudProvider != "proxmox" || stored.CloudInstanceID != "pve1/qemu/109" {
		t.Fatalf("stored node binding = (%q, %q), want (proxmox, pve1/qemu/109)", stored.CloudProvider, stored.CloudInstanceID)
	}

	// 4. Invalid provider returns 400.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-cloud-1/cloud", "r7-cloud-tok", map[string]string{
		"provider":    "aws",
		"instance_id": "i-1234",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid provider status = %d, want 400", r.StatusCode)
	}

	// 5. Missing instance_id when provider is set returns 400.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-cloud-1/cloud", "r7-cloud-tok", map[string]string{
		"provider":    "hetzner",
		"instance_id": "",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing instance_id status = %d, want 400", r.StatusCode)
	}

	// 6. Unknown node returns 404.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/does-not-exist/cloud", "r7-cloud-tok", map[string]string{
		"provider":    "webhook",
		"instance_id": "srv-99",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown node status = %d, want 404", r.StatusCode)
	}

	// 7. Clearing binding with empty strings succeeds.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-cloud-1/cloud", "r7-cloud-tok", map[string]string{
		"provider":    "",
		"instance_id": "",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("clear binding status = %d, want 200", r.StatusCode)
	}
	stored, _ = spy.GetNode(ctx, "edge-cloud-1")
	if stored.CloudProvider != "" || stored.CloudInstanceID != "" {
		t.Fatalf("expected cleared binding, got (%q, %q)", stored.CloudProvider, stored.CloudInstanceID)
	}

	// 8. Existing cloud action dispatch on POST /api/nodes/{id}/cloud remains backwards compatible.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-cloud-1/cloud", "r7-cloud-tok", map[string]string{
		"action": "snapshot",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("cloud action snapshot status = %d, want 200", r.StatusCode)
	}

	// 9. Verify audit action recorded for node_set_cloud.
	acts, err := spy.ListActions(ctx, "", "edge-cloud-1", 20)
	if err != nil {
		t.Fatalf("ListActions: %v", err)
	}
	foundSetCloud := false
	for _, a := range acts {
		if a.ActionType == "node_set_cloud" {
			foundSetCloud = true
			break
		}
	}
	if !foundSetCloud {
		t.Fatalf("expected node_set_cloud audit action, got %+v", acts)
	}
}
