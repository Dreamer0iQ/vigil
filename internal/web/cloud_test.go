package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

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

func TestOnNodeCloudBindingHookSetAndClear(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "edge-r8-1",
		Name:          "edge-r8-1",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	type bindingCall struct {
		nodeID     string
		provider   string
		instanceID string
	}
	var (
		mu    sync.Mutex
		calls []bindingCall
	)

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r8-cloud-hook-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
		OnNodeCloudBinding: func(nodeID, provider, instanceID string) {
			mu.Lock()
			calls = append(calls, bindingCall{
				nodeID:     nodeID,
				provider:   provider,
				instanceID: instanceID,
			})
			mu.Unlock()
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Set binding via POST.
	resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-r8-1/cloud", "r8-cloud-hook-tok", map[string]string{
		"provider":    "hetzner",
		"instance_id": "998877",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST set cloud binding = %d, want 200", resp.StatusCode)
	}

	// 2. Update binding via PUT.
	resp = doReq(t, http.MethodPut, ts.URL+"/api/nodes/edge-r8-1/cloud", "r8-cloud-hook-tok", map[string]string{
		"cloud_provider":    "proxmox",
		"cloud_instance_id": "pve1/qemu/200",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT update cloud binding = %d, want 200", resp.StatusCode)
	}

	// 3. Invalid provider and unknown node must NOT invoke the hook.
	resp = doReq(t, http.MethodPut, ts.URL+"/api/nodes/edge-r8-1/cloud", "r8-cloud-hook-tok", map[string]string{
		"provider":    "gcp",
		"instance_id": "inst-1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid provider = %d, want 400", resp.StatusCode)
	}
	resp = doReq(t, http.MethodPut, ts.URL+"/api/nodes/missing-node/cloud", "r8-cloud-hook-tok", map[string]string{
		"provider":    "hetzner",
		"instance_id": "111",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing node = %d, want 404", resp.StatusCode)
	}

	// 4. Clear binding via PUT with empty strings.
	resp = doReq(t, http.MethodPut, ts.URL+"/api/nodes/edge-r8-1/cloud", "r8-cloud-hook-tok", map[string]string{
		"provider":    "",
		"instance_id": "",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT clear cloud binding = %d, want 200", resp.StatusCode)
	}

	mu.Lock()
	got := append([]bindingCall(nil), calls...)
	mu.Unlock()

	want := []bindingCall{
		{nodeID: "edge-r8-1", provider: "hetzner", instanceID: "998877"},
		{nodeID: "edge-r8-1", provider: "proxmox", instanceID: "pve1/qemu/200"},
		{nodeID: "edge-r8-1", provider: "", instanceID: ""},
	}
	if len(got) != len(want) {
		t.Fatalf("OnNodeCloudBinding calls = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}
