package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

type fakeUnquarantineHub struct {
	fakeHub
	mu      sync.Mutex
	calls   []string
	errByID map[string]error
	onCall  func(ctx context.Context, nodeID string) error
}

func (h *fakeUnquarantineHub) UnquarantineNode(ctx context.Context, nodeID string) error {
	h.mu.Lock()
	h.calls = append(h.calls, nodeID)
	err := h.errByID[nodeID]
	cb := h.onCall
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if cb != nil {
		return cb(ctx, nodeID)
	}
	return nil
}

func TestNodeUnquarantineStoreFallbackAndIncidents(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		nilHub bool
	}{
		{name: "hub_without_unquarantine_interface", nilHub: false},
		{name: "nil_hub", nilHub: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewMemoryStore()
			t.Cleanup(func() { _ = st.Close() })
			eb := bus.New()
			evCh, unsub := eb.Subscribe(16)
			defer unsub()

			cfg := config.DefaultConfig()
			cfg.NodeName = "de-hub-1"
			cfg.Role = core.RoleHub
			cfg.Web.AuthToken = "unq-secret-tok"

			now := time.Now().UTC()
			if err := st.UpsertNode(ctx, &core.NodeInfo{
				ID:        "msk-node-1",
				Name:      "msk-node-1",
				Status:    core.NodeStatusTampered,
				LastSeq:   8291,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.UpsertNode(ctx, &core.NodeInfo{
				ID:        "other-node",
				Name:      "other-node",
				Status:    core.NodeStatusTampered,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}

			seedIncs := []core.Incident{
				{ID: "inc-log", NodeID: "msk-node-1", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-bin", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "binary_sha256:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-bin-changed", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusResolving, Fingerprint: "binary_sha256_changed:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-ident", NodeID: "msk-node-1", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "node_identity_tampered:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-disk", NodeID: "msk-node-1", Source: "survival", Title: "Disk pressure", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-other", NodeID: "other-node", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:other-node", CreatedAt: now, UpdatedAt: now},
			}
			for i := range seedIncs {
				inc := seedIncs[i]
				if err := st.SaveIncident(ctx, &inc); err != nil {
					t.Fatal(err)
				}
			}

			deps := Deps{
				Config:   cfg,
				Store:    st,
				EventBus: eb,
			}
			if !tc.nilHub {
				// fakeHub implements core.HubDispatcher without UnquarantineNode.
				deps.HubDispatcher = &fakeHub{}
			}
			srv := New(deps)
			defer srv.Close()
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/msk-node-1/unquarantine", "unq-secret-tok", nil)
			var body map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%+v)", resp.StatusCode, body)
			}
			if body["ok"] != true || body["node_id"] != "msk-node-1" || body["status"] != core.NodeStatusOffline {
				t.Fatalf("unexpected response body: %+v", body)
			}

			// Verify node status transitioned from tampered -> offline.
			node, err := st.GetNode(ctx, "msk-node-1")
			if err != nil {
				t.Fatalf("GetNode: %v", err)
			}
			if node.Status != core.NodeStatusOffline {
				t.Fatalf("node status = %q, want %q", node.Status, core.NodeStatusOffline)
			}

			// Verify all tamper incidents on msk-node-1 resolved, while unrelated & other-node incidents remain open.
			for _, id := range []string{"inc-log", "inc-bin", "inc-bin-changed", "inc-ident"} {
				inc, err := st.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusResolved {
					t.Fatalf("tamper incident %s status = %q, want %q", id, inc.Status, core.IncidentStatusResolved)
				}
			}
			for _, id := range []string{"inc-disk", "inc-other"} {
				inc, err := st.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusOpen {
					t.Fatalf("non-target incident %s status = %q, want %q", id, inc.Status, core.IncidentStatusOpen)
				}
			}

			// Verify other-node was not touched.
			other, err := st.GetNode(ctx, "other-node")
			if err != nil {
				t.Fatalf("GetNode(other-node): %v", err)
			}
			if other.Status != core.NodeStatusTampered {
				t.Fatalf("other-node status = %q, want %q", other.Status, core.NodeStatusTampered)
			}

			// Verify node_updated event published on EventBus.
			select {
			case ev := <-evCh:
				if ev.Type != "node_updated" || ev.NodeID != "msk-node-1" {
					t.Fatalf("unexpected bus event: %+v", ev)
				}
				if payload, ok := ev.Payload.(core.NodeInfo); !ok || payload.Status != core.NodeStatusOffline {
					t.Fatalf("unexpected bus event payload: %#v", ev.Payload)
				}
			case <-time.After(time.Second):
				t.Fatalf("timed out waiting for node_updated event on bus")
			}

			// Verify audit record created.
			acts, err := st.ListActions(ctx, "", "msk-node-1", 10)
			if err != nil {
				t.Fatalf("ListActions: %v", err)
			}
			foundAudit := false
			for _, a := range acts {
				if a.ActionType == "node_unquarantine" && a.Status == core.ActionStatusApplied {
					foundAudit = true
					break
				}
			}
			if !foundAudit {
				t.Fatalf("expected node_unquarantine audit action, got %+v", acts)
			}
		})
	}
}

func TestNodeUnquarantineDelegatesToHubDispatcher(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	t.Cleanup(func() { _ = st.Close() })
	eb := bus.New()
	evCh, unsub := eb.Subscribe(8)
	defer unsub()

	now := time.Now().UTC()
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:        "edge-hub-1",
		Name:      "edge-hub-1",
		Status:    core.NodeStatusTampered,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	unqHub := &fakeUnquarantineHub{
		errByID: map[string]error{
			"missing-node": core.ErrNotFound,
			"boom-node":    errors.New("db failed with TOPSECRET token"),
		},
		onCall: func(ctx context.Context, nodeID string) error {
			n, err := st.GetNode(ctx, nodeID)
			if err != nil {
				return err
			}
			n.Status = core.NodeStatusOffline
			return st.UpsertNode(ctx, n)
		},
	}

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Web.AuthToken = "hub-unq-tok"

	srv := New(Deps{
		Config:        cfg,
		Store:         st,
		EventBus:      eb,
		HubDispatcher: unqHub,
		RedactorFn: func(s string) string {
			return strings.ReplaceAll(s, "TOPSECRET", "[REDACTED]")
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Success delegates to HubDispatcher.UnquarantineNode and publishes node_updated.
	resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-hub-1/unquarantine", "hub-unq-tok", map[string]any{})
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%+v)", resp.StatusCode, body)
	}
	if body["ok"] != true || body["node_id"] != "edge-hub-1" || body["status"] != core.NodeStatusOffline {
		t.Fatalf("unexpected body: %+v", body)
	}
	unqHub.mu.Lock()
	calls := append([]string(nil), unqHub.calls...)
	unqHub.mu.Unlock()
	if len(calls) != 1 || calls[0] != "edge-hub-1" {
		t.Fatalf("expected HubDispatcher.UnquarantineNode called with edge-hub-1, got %v", calls)
	}
	select {
	case ev := <-evCh:
		if ev.Type != "node_updated" || ev.NodeID != "edge-hub-1" {
			t.Fatalf("unexpected bus event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for node_updated event")
	}

	// 2. core.ErrNotFound from HubDispatcher -> 404.
	resp404 := doReq(t, http.MethodPost, ts.URL+"/api/nodes/missing-node/unquarantine", "hub-unq-tok", nil)
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("missing-node status = %d, want 404", resp404.StatusCode)
	}

	// 3. Unexpected error -> 500 with redaction.
	resp500 := doReq(t, http.MethodPost, ts.URL+"/api/nodes/boom-node/unquarantine", "hub-unq-tok", nil)
	var errBody map[string]any
	_ = json.NewDecoder(resp500.Body).Decode(&errBody)
	_ = resp500.Body.Close()
	if resp500.StatusCode != http.StatusInternalServerError {
		t.Fatalf("boom-node status = %d, want 500", resp500.StatusCode)
	}
	if msg, _ := errBody["error"].(string); strings.Contains(msg, "TOPSECRET") || !strings.Contains(msg, "[REDACTED]") {
		t.Fatalf("expected redacted 500 error, got %q", msg)
	}
}

func TestNodeUnquarantine404AndAuthCSRF(t *testing.T) {
	env := newTestEnv(t, "unq-auth-csrf-tok")
	ctx := context.Background()
	if err := env.store.UpsertNode(ctx, &core.NodeInfo{
		ID:        "tampered-csrf",
		Name:      "tampered-csrf",
		Status:    core.NodeStatusTampered,
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Unknown node -> 404 Not Found.
	resp404 := doReq(t, http.MethodPost, env.ts.URL+"/api/nodes/does-not-exist/unquarantine", "unq-auth-csrf-tok", nil)
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown node status = %d, want 404", resp404.StatusCode)
	}

	// 2. Unauthenticated & bad bearer -> 401 Unauthorized.
	for _, tok := range []string{"", "wrong-token"} {
		resp := doReq(t, http.MethodPost, env.ts.URL+"/api/nodes/tampered-csrf/unquarantine", tok, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token=%q status = %d, want 401", tok, resp.StatusCode)
		}
	}

	// 3. Login to get auth cookie and test CSRF enforcement on POST /api/nodes/{id}/unquarantine.
	loginResp := doReq(t, http.MethodPost, env.ts.URL+"/api/login", "", map[string]string{"token": "unq-auth-csrf-tok"})
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == authCookieName {
			cookie = c
			break
		}
	}
	_ = loginResp.Body.Close()
	if cookie == nil {
		t.Fatalf("expected auth cookie from /api/login")
	}

	serverURL, err := url.Parse(env.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	sameOrigin := serverURL.Scheme + "://" + serverURL.Host

	sendCookie := func(headers map[string]string, body string) int {
		t.Helper()
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		var req *http.Request
		var reqErr error
		if rdr != nil {
			req, reqErr = http.NewRequest(http.MethodPost, env.ts.URL+"/api/nodes/tampered-csrf/unquarantine", rdr)
		} else {
			req, reqErr = http.NewRequest(http.MethodPost, env.ts.URL+"/api/nodes/tampered-csrf/unquarantine", nil)
		}
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.AddCookie(cookie)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Cross-site Sec-Fetch-Site -> 403.
	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "cross-site",
		"Origin":         sameOrigin,
		"Content-Type":   "application/json",
	}, `{}`); code != http.StatusForbidden {
		t.Fatalf("cross-site CSRF status = %d, want 403", code)
	}

	// Mismatched Origin -> 403.
	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "http://evil.example.com",
		"Content-Type":   "application/json",
	}, `{}`); code != http.StatusForbidden {
		t.Fatalf("origin mismatch CSRF status = %d, want 403", code)
	}

	// Non-JSON Content-Type -> 415.
	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
		"Content-Type":   "text/plain",
	}, `{}`); code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain CSRF status = %d, want 415", code)
	}

	// Node must STILL be tampered after rejected auth/CSRF calls!
	stillTampered, err := env.store.GetNode(ctx, "tampered-csrf")
	if err != nil {
		t.Fatal(err)
	}
	if stillTampered.Status != core.NodeStatusTampered {
		t.Fatalf("node status mutated despite rejected CSRF/auth: got %q", stillTampered.Status)
	}

	// Valid same-origin cookie request -> 200 OK.
	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
		"Content-Type":   "application/json",
	}, `{}`); code != http.StatusOK {
		t.Fatalf("valid same-origin cookie request status = %d, want 200", code)
	}

	updated, err := env.store.GetNode(ctx, "tampered-csrf")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != core.NodeStatusOffline {
		t.Fatalf("node status after valid cookie unquarantine = %q, want %q", updated.Status, core.NodeStatusOffline)
	}
}
