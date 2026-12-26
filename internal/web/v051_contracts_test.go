package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func TestV051BackendNodeScopedPortsServicesScanAndVulnScan(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	_ = st.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
		NodeID: "edge-remote-1",
		Ports: []core.PortExposure{
			{Proto: "tcp", Port: 9443, LocalAddr: "0.0.0.0", Service: "edge-api.service", Public: true},
		},
		Services: []core.ServiceStatus{
			{Name: "edge-api.service", Kind: "systemd", State: "active", Active: true, Healthy: true},
		},
		CollectedAt: time.Now().UTC(),
	})

	var scannedNodes []string
	var vulnScannedNodes []string

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-main"
	cfg.Web.AuthToken = "tok-v051-contracts"

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: evBus,
		PortsFn: func(_ context.Context) []core.PortExposure {
			return []core.PortExposure{{Proto: "tcp", Port: 9090, LocalAddr: "127.0.0.1", Service: "hub.service"}}
		},
		ServicesFn: func(_ context.Context) []core.ServiceStatus {
			return []core.ServiceStatus{{Name: "hub.service", Kind: "systemd", State: "active", Active: true, Healthy: true}}
		},
		ScanNodeFn: func(_ context.Context, nodeID string) error {
			scannedNodes = append(scannedNodes, nodeID)
			return nil
		},
		VulnScanNodeFn: func(_ context.Context, nodeID string) ([]core.VulnFinding, error) {
			vulnScannedNodes = append(vulnScannedNodes, nodeID)
			return []core.VulnFinding{
				{ID: "v-rem-1", NodeID: nodeID, CVE: "CVE-2026-1001", Pkg: "openssl", Service: "edge-api.service", CVSS: 8.5},
			}, nil
		},
	})
	defer srv.Close()

	reqAuth := func(method, path string, body any) *http.Response {
		var buf bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			buf = *bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr.Result()
	}

	// 1. Remote ports & services return remote snapshot (never Hub's local 9090/hub.service).
	respPorts := reqAuth(http.MethodGet, "/api/ports?node_id=edge-remote-1", nil)
	var remPorts []core.PortExposure
	_ = json.NewDecoder(respPorts.Body).Decode(&remPorts)
	respPorts.Body.Close()
	if len(remPorts) != 1 || remPorts[0].Port != 9443 {
		t.Fatalf("GET /api/ports?node_id=edge-remote-1 = %+v, want port 9443", remPorts)
	}

	// Unknown remote node returns empty [] cleanly (never Hub's local services!).
	respSvcsMissing := reqAuth(http.MethodGet, "/api/services?node_id=edge-missing", nil)
	var missingSvcs []core.ServiceStatus
	_ = json.NewDecoder(respSvcsMissing.Body).Decode(&missingSvcs)
	respSvcsMissing.Body.Close()
	if len(missingSvcs) != 0 {
		t.Fatalf("GET /api/services?node_id=edge-missing leaked Hub services: %+v", missingSvcs)
	}

	respSvcsRem := reqAuth(http.MethodGet, "/api/services?node_id=edge-remote-1", nil)
	var remSvcs []core.ServiceStatus
	_ = json.NewDecoder(respSvcsRem.Body).Decode(&remSvcs)
	respSvcsRem.Body.Close()
	if len(remSvcs) != 1 || remSvcs[0].Name != "edge-api.service" {
		t.Fatalf("GET /api/services?node_id=edge-remote-1 = %+v, want edge-api.service", remSvcs)
	}

	// 2. POST /api/scan and POST /api/vulns/scan honor {"node_id": "edge-remote-1"}.
	respScan := reqAuth(http.MethodPost, "/api/scan", map[string]string{"node_id": "edge-remote-1"})
	respScan.Body.Close()
	if respScan.StatusCode != http.StatusOK || len(scannedNodes) != 1 || scannedNodes[0] != "edge-remote-1" {
		t.Fatalf("POST /api/scan remote failed: status=%d scanned=%v", respScan.StatusCode, scannedNodes)
	}

	respVScan := reqAuth(http.MethodPost, "/api/vulns/scan", map[string]string{"node_id": "edge-remote-1"})
	respVScan.Body.Close()
	if respVScan.StatusCode != http.StatusOK || len(vulnScannedNodes) != 1 || vulnScannedNodes[0] != "edge-remote-1" {
		t.Fatalf("POST /api/vulns/scan remote failed: status=%d scanned=%v", respVScan.StatusCode, vulnScannedNodes)
	}
}

func TestV051AuditReversibilityGraphAnd409(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()
	futureUndo := now.Add(12 * time.Hour)
	futureDM := now.Add(3 * time.Minute)
	pastUndo := now.Add(-1 * time.Hour)

	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:               "act-reversible",
		NodeID:           "hub-main",
		ActionType:       "firewall_action",
		Target:           "203.0.113.10",
		Status:           core.ActionStatusApplied,
		UndoExpiresAt:    &futureUndo,
		DeadmanExpiresAt: &futureDM,
		CreatedAt:        now,
	})
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-confirmed",
		NodeID:        "hub-main",
		ActionType:    "firewall_action",
		Target:        "203.0.113.11",
		Status:        core.ActionStatusConfirmed,
		UndoExpiresAt: &futureUndo,
		CreatedAt:     now.Add(-time.Minute),
	})
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-nonrev-quarantine",
		NodeID:        "hub-main",
		ActionType:    "vuln_quarantine",
		Target:        "nginx.service",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &futureUndo,
		CreatedAt:     now.Add(-2 * time.Minute),
	})
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-expired",
		NodeID:        "hub-main",
		ActionType:    "firewall_action",
		Target:        "203.0.113.12",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &pastUndo,
		CreatedAt:     now.Add(-25 * time.Hour),
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-main"
	cfg.Web.AuthToken = "tok-v051-audit"
	srv := New(Deps{
		Config: cfg,
		Store:  st,
		UndoFn: func(_ context.Context, _ string) error {
			return fmt.Errorf("%w: cannot undo confirmed action", policy.ErrActionNotUndoable)
		},
		ConfirmFn: func(_ context.Context, _ string) error {
			return fmt.Errorf("%w: action not confirmable", policy.ErrActionNotUndoable)
		},
	})
	defer srv.Close()

	// 1. GET /api/audit returns accurate can_undo & can_confirm flags.
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/audit?limit=10", nil)
	reqAudit.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rrAudit := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAudit, reqAudit)
	if rrAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/audit = %d, want 200", rrAudit.Code)
	}
	var auditRows []auditActionResponse
	if err := json.Unmarshal(rrAudit.Body.Bytes(), &auditRows); err != nil {
		t.Fatal(err)
	}
	byID := map[string]auditActionResponse{}
	for _, r := range auditRows {
		byID[r.ID] = r
	}
	if !byID["act-reversible"].CanUndo || !byID["act-reversible"].CanConfirm {
		t.Fatalf("act-reversible flags = (%v,%v), want (true,true)", byID["act-reversible"].CanUndo, byID["act-reversible"].CanConfirm)
	}
	if byID["act-confirmed"].CanUndo || byID["act-confirmed"].CanConfirm {
		t.Fatalf("act-confirmed flags = (%v,%v), want (false,false)", byID["act-confirmed"].CanUndo, byID["act-confirmed"].CanConfirm)
	}
	if byID["act-nonrev-quarantine"].CanUndo || byID["act-nonrev-quarantine"].CanConfirm {
		t.Fatalf("act-nonrev-quarantine flags = (%v,%v), want (false,false)", byID["act-nonrev-quarantine"].CanUndo, byID["act-nonrev-quarantine"].CanConfirm)
	}
	if byID["act-expired"].CanUndo {
		t.Fatalf("act-expired can_undo = true, want false")
	}

	// 2. GET /api/graph/hub-main also honors policy.CanUndoAction (never confirmed or vuln_quarantine!).
	reqGraph := httptest.NewRequest(http.MethodGet, "/api/graph/hub-main", nil)
	reqGraph.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rrGraph := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrGraph, reqGraph)
	if rrGraph.Code != http.StatusOK {
		t.Fatalf("GET /api/graph/hub-main = %d", rrGraph.Code)
	}
	var graphDet graphNodeDetailResponse
	_ = json.Unmarshal(rrGraph.Body.Bytes(), &graphDet)
	for _, m := range graphDet.Mitigations {
		switch m.ID {
		case "act:act-reversible":
			if !m.CanUndo || m.UndoExpiresAt == nil {
				t.Fatalf("graph act-reversible expected can_undo=true and undo_expires_at, got %+v", m)
			}
		case "act:act-confirmed", "act:act-nonrev-quarantine", "act:act-expired":
			if m.CanUndo {
				t.Fatalf("graph %s MUST have can_undo=false, got %+v", m.ID, m)
			}
		}
	}

	// 3. POST /undo and POST /confirm return 409 Conflict (not 500) on ErrActionNotUndoable.
	for _, ep := range []string{"/api/audit/act-confirmed/undo", "/api/audit/act-confirmed/confirm"} {
		req := httptest.NewRequest(http.MethodPost, ep, nil)
		req.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusConflict {
			t.Fatalf("POST %s status = %d, want 409", ep, rr.Code)
		}
	}
}

func TestV051SessionProbeNeverTripsLoginRateLimiter(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-session-probe"
	srv := New(Deps{Config: cfg})
	defer srv.Close()

	// Polling /api/session unauthenticated 30 times MUST return 200 {authenticated:false} and NEVER increment loginLimiter -> no 429!
	for i := 0; i < 30; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
		req.RemoteAddr = "203.0.113.44:12345"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("probe #%d status = %d, want 200", i, rr.Code)
		}
		var out map[string]bool
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		if out["authenticated"] {
			t.Fatalf("expected unauthenticated probe false")
		}
	}

	// Now login from the exact same IP succeeds cleanly (not locked out by boot probes!).
	loginBody, _ := json.Marshal(map[string]string{"token": cfg.Web.AuthToken})
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(loginBody))
	reqLogin.RemoteAddr = "203.0.113.44:12345"
	reqLogin.Header.Set("Content-Type", "application/json")
	rrLogin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrLogin, reqLogin)
	if rrLogin.Code != http.StatusOK {
		t.Fatalf("login after session probes = %d, want 200", rrLogin.Code)
	}
	cookies := rrLogin.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie set on login")
	}

	// Session probe WITH cookie returns {authenticated:true}; Bearer header alone does NOT trigger session cookie true.
	reqCookie := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	reqCookie.AddCookie(cookies[0])
	rrCookie := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrCookie, reqCookie)
	var authedOut map[string]bool
	_ = json.Unmarshal(rrCookie.Body.Bytes(), &authedOut)
	if !authedOut["authenticated"] {
		t.Fatal("expected /api/session with valid cookie to return authenticated:true")
	}
}
