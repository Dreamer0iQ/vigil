package web

import (
	"context"
	"encoding/json"
	"errors"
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

type r8BlockingAgent struct {
	mu           sync.Mutex
	resolveCalls atomic.Int32
	resolveFn    func(ctx context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error)
	huntNodeIDs  []string
	askNodeIDs   []string
}

func (a *r8BlockingAgent) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	return inc, nil
}
func (a *r8BlockingAgent) RunThreatHunt(_ context.Context, nodeID string) (*core.Incident, error) {
	a.mu.Lock()
	a.huntNodeIDs = append(a.huntNodeIDs, nodeID)
	a.mu.Unlock()
	return &core.Incident{ID: "inc-hunt-r8", NodeID: nodeID, Status: core.IncidentStatusOpen}, nil
}
func (a *r8BlockingAgent) AssessVulns(_ context.Context, _ string, _ []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}
func (a *r8BlockingAgent) AnalyzeDiskHygiene(_ context.Context, nodeID string) (*core.Incident, error) {
	return &core.Incident{ID: "inc-disk-r8", NodeID: nodeID, Status: core.IncidentStatusOpen}, nil
}
func (a *r8BlockingAgent) ExecuteResolve(ctx context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
	a.resolveCalls.Add(1)
	if a.resolveFn != nil {
		return a.resolveFn(ctx, inc, act)
	}
	cp := *inc
	cp.Status = core.IncidentStatusResolved
	return &cp, nil
}
func (a *r8BlockingAgent) AskChat(_ context.Context, nodeID, _ string) (string, error) {
	a.mu.Lock()
	a.askNodeIDs = append(a.askNodeIDs, nodeID)
	a.mu.Unlock()
	return "answer for " + nodeID, nil
}
func (a *r8BlockingAgent) CancelAll()     {}
func (a *r8BlockingAgent) SetPaused(bool) {}
func (a *r8BlockingAgent) IsPaused() bool { return false }

func TestHandleResolveIncidentClosedStatusAndConcurrentDedup(t *testing.T) {
	ctx := context.Background()

	t.Run("closed_statuses_return_409", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()
		ag := &r8BlockingAgent{}
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "r8-res-tok"

		srv := New(Deps{
			Config:      cfg,
			Store:       st,
			EventBus:    bus.New(),
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		now := time.Now().UTC()
		for _, status := range []string{
			core.IncidentStatusResolved,
			"false_positive",
			core.IncidentStatusIgnored,
			core.IncidentStatusContained,
			core.IncidentStatusResolving,
		} {
			incID := "inc-closed-" + status
			if err := st.SaveIncident(ctx, &core.Incident{
				ID:        incID,
				NodeID:    "edge-1",
				Title:     "Closed incident " + status,
				Severity:  core.SeverityHigh,
				Status:    status,
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				t.Fatalf("SaveIncident(%s): %v", status, err)
			}

			resp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/"+incID+"/resolve", "r8-res-tok", map[string]string{"action": "resolve"})
			var body map[string]string
			_ = json.NewDecoder(resp.Body).Decode(&body)
			resp.Body.Close()

			if resp.StatusCode != http.StatusConflict {
				t.Errorf("status=%q: HTTP status = %d, want 409 (body=%v)", status, resp.StatusCode, body)
			}
			if !strings.Contains(body["error"], status) {
				t.Errorf("status=%q: expected error message mentioning status, got %q", status, body["error"])
			}
		}
		if got := ag.resolveCalls.Load(); got != 0 {
			t.Fatalf("ExecuteResolve called %d times on closed incidents, want 0", got)
		}
	})

	t.Run("concurrent_duplicate_returns_409_and_releases_slot", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()

		entered := make(chan struct{})
		release := make(chan struct{})
		var failOnce atomic.Bool

		ag := &r8BlockingAgent{
			resolveFn: func(ctx context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
				if failOnce.Swap(false) {
					return nil, errors.New("transient llm error")
				}
				close(entered)
				<-release
				if err := st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved); err != nil {
					return nil, err
				}
				cp := *inc
				cp.Status = core.IncidentStatusResolved
				return &cp, nil
			},
		}

		now := time.Now().UTC()
		if err := st.SaveIncident(ctx, &core.Incident{
			ID:        "inc-race-1",
			NodeID:    "edge-1",
			Title:     "Concurrent resolve target",
			Severity:  core.SeverityCritical,
			Status:    core.IncidentStatusOpen,
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "r8-race-tok"
		srv := New(Deps{
			Config:      cfg,
			Store:       st,
			EventBus:    bus.New(),
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// First ensure a failed resolve releases the in-flight lock so retries succeed.
		failOnce.Store(true)
		errResp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
		errResp.Body.Close()
		if errResp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("failed resolve status = %d, want 500", errResp.StatusCode)
		}

		// Launch request 1 which blocks inside ExecuteResolve.
		firstStatusCh := make(chan int, 1)
		go func() {
			r := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
			r.Body.Close()
			firstStatusCh <- r.StatusCode
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first resolve to enter ExecuteResolve")
		}

		// Concurrent request 2 for the same incident ID must immediately fail with 409 Conflict.
		dupResp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
		var dupBody map[string]string
		_ = json.NewDecoder(dupResp.Body).Decode(&dupBody)
		dupResp.Body.Close()
		if dupResp.StatusCode != http.StatusConflict {
			t.Fatalf("concurrent duplicate resolve status = %d, want 409 (body=%v)", dupResp.StatusCode, dupBody)
		}
		if !strings.Contains(strings.ToLower(dupBody["error"]), "already") {
			t.Fatalf("expected clear conflict message, got %q", dupBody["error"])
		}

		// Release request 1 and verify it succeeds.
		close(release)
		select {
		case code := <-firstStatusCh:
			if code != http.StatusOK {
				t.Fatalf("first resolve status = %d, want 200", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first resolve to finish")
		}

		// ExecuteResolve should have run twice total (1 failed + 1 succeeded; 0 for duplicate).
		if got := ag.resolveCalls.Load(); got != 2 {
			t.Fatalf("ExecuteResolve calls = %d, want 2", got)
		}

		// Subsequent request after completion must return 409 because status is now resolved.
		afterResp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
		afterResp.Body.Close()
		if afterResp.StatusCode != http.StatusConflict {
			t.Fatalf("post-resolution repeat status = %d, want 409", afterResp.StatusCode)
		}
	})
}

func TestOverviewHuntAndAskDefaultLocalNodeID(t *testing.T) {
	t.Run("configured_node_name", func(t *testing.T) {
		ag := &r8BlockingAgent{}
		eb := bus.New()
		subCh, unsub := eb.Subscribe(16)
		defer unsub()

		cfg := config.DefaultConfig()
		cfg.NodeName = "hub-prod-1"
		cfg.Web.AuthToken = "r8-node-tok"

		srv := New(Deps{
			Config:      cfg,
			EventBus:    eb,
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// Empty node_id on /api/hunt defaults to configured NodeName.
		resp := doReq(t, http.MethodPost, ts.URL+"/api/hunt", "r8-node-tok", map[string]string{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/hunt = %d, want 200", resp.StatusCode)
		}
		select {
		case ev := <-subCh:
			if ev.Type != "hunt" || ev.NodeID != "hub-prod-1" {
				t.Fatalf("hunt bus event = %+v, want NodeID=hub-prod-1", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("expected hunt bus event")
		}

		// Explicit node_id on /api/hunt is preserved.
		resp = doReq(t, http.MethodPost, ts.URL+"/api/hunt", "r8-node-tok", map[string]string{"node_id": "remote-edge-9"})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/hunt explicit = %d, want 200", resp.StatusCode)
		}

		// Empty node_id on /api/ask defaults to configured NodeName.
		resp = doReq(t, http.MethodPost, ts.URL+"/api/ask", "r8-node-tok", map[string]string{"prompt": "check ports"})
		var askResp map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&askResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/ask = %d, want 200", resp.StatusCode)
		}
		if askResp["node_id"] != "hub-prod-1" {
			t.Fatalf("POST /api/ask response node_id = %q, want hub-prod-1", askResp["node_id"])
		}

		// Explicit node_id on /api/ask is preserved.
		resp = doReq(t, http.MethodPost, ts.URL+"/api/ask", "r8-node-tok", map[string]string{"node_id": "remote-edge-9", "prompt": "check ram"})
		askResp = nil
		_ = json.NewDecoder(resp.Body).Decode(&askResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || askResp["node_id"] != "remote-edge-9" {
			t.Fatalf("POST /api/ask explicit = (%d, %v), want (200, remote-edge-9)", resp.StatusCode, askResp)
		}

		ag.mu.Lock()
		defer ag.mu.Unlock()
		if len(ag.huntNodeIDs) != 2 || ag.huntNodeIDs[0] != "hub-prod-1" || ag.huntNodeIDs[1] != "remote-edge-9" {
			t.Fatalf("RunThreatHunt nodeIDs = %v, want [hub-prod-1 remote-edge-9]", ag.huntNodeIDs)
		}
		if len(ag.askNodeIDs) != 2 || ag.askNodeIDs[0] != "hub-prod-1" || ag.askNodeIDs[1] != "remote-edge-9" {
			t.Fatalf("AskChat nodeIDs = %v, want [hub-prod-1 remote-edge-9]", ag.askNodeIDs)
		}
	})

	t.Run("empty_node_name_falls_back_to_local", func(t *testing.T) {
		ag := &r8BlockingAgent{}
		cfg := config.DefaultConfig()
		cfg.NodeName = "   "
		cfg.Web.AuthToken = "r8-local-tok"

		srv := New(Deps{
			Config:      cfg,
			EventBus:    bus.New(),
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		resp := doReq(t, http.MethodPost, ts.URL+"/api/hunt", "r8-local-tok", map[string]string{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/hunt = %d, want 200", resp.StatusCode)
		}

		resp = doReq(t, http.MethodPost, ts.URL+"/api/ask", "r8-local-tok", map[string]string{"prompt": "status?"})
		var askResp map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&askResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || askResp["node_id"] != "local" {
			t.Fatalf("POST /api/ask = (%d, %v), want (200, local)", resp.StatusCode, askResp)
		}

		ag.mu.Lock()
		defer ag.mu.Unlock()
		if len(ag.huntNodeIDs) != 1 || ag.huntNodeIDs[0] != "local" {
			t.Fatalf("RunThreatHunt nodeIDs = %v, want [local]", ag.huntNodeIDs)
		}
		if len(ag.askNodeIDs) != 1 || ag.askNodeIDs[0] != "local" {
			t.Fatalf("AskChat nodeIDs = %v, want [local]", ag.askNodeIDs)
		}
	})
}
