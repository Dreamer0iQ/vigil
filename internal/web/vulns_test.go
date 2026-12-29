package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestHandleQuarantineSystemServiceSkipsDisable(t *testing.T) {
	mem := store.NewMemoryStore()
	if err := mem.UpsertVuln(context.Background(), &core.VulnFinding{
		ID:      "vuln-sys-1",
		NodeID:  "hub-test",
		CVE:     "CVE-2026-0001",
		Pkg:     "openssl",
		Service: "system",
		Status:  core.VulnStatusOpen,
	}); err != nil {
		t.Fatal(err)
	}
	var disableHits atomic.Int32
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-q"
	cfg.NodeName = "hub-test"
	srv := New(Deps{
		Config: cfg,
		Store:  mem,
		DisableServiceFn: func(_ context.Context, _, svc string) error {
			disableHits.Add(1)
			t.Errorf("DisableServiceFn must NOT be called for service=%q", svc)
			return nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/vulns/vuln-sys-1/quarantine", nil)
	req.Header.Set("Authorization", "Bearer tok-q")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != http.StatusOK || body["status"] != core.VulnStatusQuarantined || disableHits.Load() != 0 {
		t.Fatalf("unexpected quarantine response: code=%d body=%+v disableHits=%d", resp.StatusCode, body, disableHits.Load())
	}
}

func TestVulnScanDoesNotRedundantlyUpsertVulns(t *testing.T) {
	spy := &spyR6Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "vuln-scan-tok"

	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
		VulnScanFn: func(ctx context.Context) ([]core.VulnFinding, error) {
			findings := []core.VulnFinding{
				{ID: "v-1", NodeID: "edge-1", CVE: "CVE-2026-1001", Pkg: "openssl", CVSS: 9.1},
				{ID: "v-2", NodeID: "edge-1", CVE: "CVE-2026-1002", Pkg: "curl", CVSS: 7.5},
			}
			_ = spy.UpsertVulnsBatch(ctx, findings)
			return findings, nil
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodPost, ts.URL+"/api/vulns/scan", "vuln-scan-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/vulns/scan = %d, want 200", resp.StatusCode)
	}
	if got := spy.upsertVulnCalls.Load(); got != 0 {
		t.Fatalf("expected 0 redundant per-row UpsertVuln calls in handleVulnScan, got %d", got)
	}
}

func TestVulnQuarantineRestoreFailClosedSerializationAndRedaction(t *testing.T) {
	ctx := context.Background()

	// 1. Fail closed with 501 when DisableServiceFn / RestoreServiceFn are nil.
	t.Run("nil_callbacks_return_501", func(t *testing.T) {
		mem := store.NewMemoryStore()
		defer mem.Close()
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-nil-1", NodeID: "edge-1", CVE: "CVE-2026-1001", Service: "nginx", Status: core.VulnStatusOpen,
		})
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-nil-tok"
		srv := New(Deps{Config: cfg, Store: mem})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		rq := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-nil-1/quarantine", "q-nil-tok", nil)
		rq.Body.Close()
		if rq.StatusCode != http.StatusNotImplemented {
			t.Fatalf("quarantine with nil DisableServiceFn = %d, want 501", rq.StatusCode)
		}
		if v, _ := mem.GetVuln(ctx, "v-nil-1"); v.Status != core.VulnStatusOpen {
			t.Fatalf("vuln falsely marked %q when DisableServiceFn == nil", v.Status)
		}

		rr := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-nil-1/restore", "q-nil-tok", nil)
		rr.Body.Close()
		if rr.StatusCode != http.StatusNotImplemented {
			t.Fatalf("restore with nil RestoreServiceFn = %d, want 501", rr.StatusCode)
		}
	})

	// 2. Fail closed with 400 when v.Service == "" or invalid unit name.
	t.Run("empty_or_invalid_service_returns_400", func(t *testing.T) {
		mem := store.NewMemoryStore()
		defer mem.Close()
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-empty-svc", NodeID: "edge-1", CVE: "CVE-2026-1002", Service: "", Status: core.VulnStatusOpen,
		})
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-bad-svc", NodeID: "edge-1", CVE: "CVE-2026-1003", Service: "../bad;id", Status: core.VulnStatusOpen,
		})
		var cbCalls atomic.Int32
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-empty-tok"
		srv := New(Deps{
			Config: cfg,
			Store:  mem,
			DisableServiceFn: func(context.Context, string, string) error {
				cbCalls.Add(1)
				return nil
			},
			RestoreServiceFn: func(context.Context, string, string) error {
				cbCalls.Add(1)
				return nil
			},
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		for _, ep := range []string{
			"/api/vulns/v-empty-svc/quarantine",
			"/api/vulns/v-empty-svc/restore",
			"/api/vulns/v-bad-svc/quarantine",
			"/api/vulns/v-bad-svc/restore",
		} {
			resp := doReq(t, http.MethodPost, ts.URL+ep, "q-empty-tok", nil)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("POST %s = %d, want 400", ep, resp.StatusCode)
			}
		}
		if cbCalls.Load() != 0 {
			t.Fatalf("service callback invoked %d times for empty/invalid service, want 0", cbCalls.Load())
		}
		if v, _ := mem.GetVuln(ctx, "v-empty-svc"); v.Status != core.VulnStatusOpen {
			t.Fatalf("empty-service vuln falsely mutated to %q", v.Status)
		}
	})

	// 3. Sanitize URL/service errors via netguard.SanitizeURLError + s.redact.
	t.Run("sanitizes_service_and_url_errors", func(t *testing.T) {
		mem := store.NewMemoryStore()
		defer mem.Close()
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-err-1", NodeID: "edge-1", CVE: "CVE-2026-1004", Service: "nginx", Status: core.VulnStatusOpen,
		})
		rawErr := fmt.Errorf("dispatch failed: %w key=sk-live1234567890abcdef CUSTOM_SVC_SECRET", &url.Error{
			Op:  "Post",
			URL: "https://admin:TopSecretPass@10.0.0.5:8443/cmd?token=QuerySecretXYZ",
			Err: errors.New("connection refused"),
		})
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-redact-tok"
		srv := New(Deps{
			Config:           cfg,
			Store:            mem,
			DisableServiceFn: func(context.Context, string, string) error { return rawErr },
			RestoreServiceFn: func(context.Context, string, string) error { return rawErr },
			RedactorFn: func(s string) string {
				return strings.ReplaceAll(s, "CUSTOM_SVC_SECRET", "[CUSTOM_REDACTED]")
			},
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		for _, ep := range []string{"/api/vulns/v-err-1/quarantine", "/api/vulns/v-err-1/restore"} {
			resp := doReq(t, http.MethodPost, ts.URL+ep, "q-redact-tok", nil)
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("POST %s = %d, want 500", ep, resp.StatusCode)
			}
			msg, _ := out["error"].(string)
			for _, leaked := range []string{"TopSecretPass", "QuerySecretXYZ", "sk-live1234567890abcdef", "CUSTOM_SVC_SECRET"} {
				if strings.Contains(msg, leaked) {
					t.Fatalf("POST %s error leaked secret %q: %s", ep, leaked, msg)
				}
			}
		}
	})

	// 4. Serialize concurrent Promise.all quarantine/restore calls per vulnID and per service unit
	// (including nginx vs nginx.service) and survive SaveAction error cleanly.
	t.Run("serializes_concurrent_service_calls_and_handles_save_action_error", func(t *testing.T) {
		fs := &failingMutationStore{MemoryStore: store.NewMemoryStore()}
		defer fs.Close()
		fs.failSaveAction.Store(true)

		_ = fs.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-par-1", NodeID: "edge-1", CVE: "CVE-2026-2001", Service: "nginx", Status: core.VulnStatusOpen,
		})
		_ = fs.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-par-2", NodeID: "edge-1", CVE: "CVE-2026-2002", Service: "nginx.service", Status: core.VulnStatusOpen,
		})

		var inFlight atomic.Int32
		var maxConcurrent atomic.Int32
		var totalCalls atomic.Int32
		track := func() error {
			cur := inFlight.Add(1)
			totalCalls.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			inFlight.Add(-1)
			return nil
		}

		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-ser-tok"
		srv := New(Deps{
			Config:           cfg,
			Store:            fs,
			DisableServiceFn: func(context.Context, string, string) error { return track() },
			RestoreServiceFn: func(context.Context, string, string) error { return track() },
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		paths := []string{
			"/api/vulns/v-par-1/quarantine",
			"/api/vulns/v-par-2/quarantine",
			"/api/vulns/v-par-1/restore",
			"/api/vulns/v-par-2/restore",
		}
		var wg sync.WaitGroup
		wg.Add(len(paths))
		for _, p := range paths {
			p := p
			go func() {
				defer wg.Done()
				resp := doReq(t, http.MethodPost, ts.URL+p, "q-ser-tok", nil)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("concurrent POST %s = %d, want 200", p, resp.StatusCode)
				}
			}()
		}
		wg.Wait()

		if got := totalCalls.Load(); got != int32(len(paths)) {
			t.Fatalf("total service calls = %d, want %d", got, len(paths))
		}
		if got := maxConcurrent.Load(); got != 1 {
			t.Fatalf("max concurrent service calls on shared nginx unit = %d, want 1 (serialized)", got)
		}

		srv.vulnLocks.mu.Lock()
		leaked := len(srv.vulnLocks.entries)
		srv.vulnLocks.mu.Unlock()
		if leaked != 0 {
			t.Fatalf("vulnLocks leaked %d entries after completion, want 0", leaked)
		}
	})
}

func TestV052VulnPatchEndpointsAndDeadlines(t *testing.T) {
	if d, ok := writeDeadlineForPath("/api/vulns/v-1/patch-plan"); !ok || d != longRunningWriteDeadline {
		t.Fatalf("writeDeadlineForPath(patch-plan) = (%v, %v), want (%v, true)", d, ok, longRunningWriteDeadline)
	}
	if d, ok := writeDeadlineForPath("/api/vulns/v-1/patch"); !ok || d != patchWriteDeadline {
		t.Fatalf("writeDeadlineForPath(patch) = (%v, %v), want (%v, true)", d, ok, patchWriteDeadline)
	}

	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()
	_ = st.UpsertVulnsBatch(context.Background(), []core.VulnFinding{
		{
			ID:             "v-brotli-1",
			NodeID:         "msk-node-1",
			CVE:            "CVE-2026-111497",
			KEV:            true,
			CVSS:           9.8,
			Pkg:            "brotli",
			Version:        "1.0.9-2build6",
			Ecosystem:      "Ubuntu:22.04:LTS",
			PatchAvailable: true,
			PatchVersion:   "1.0.9-2ubuntu0.1",
			Status:         core.VulnStatusOpen,
			DetectedAt:     now,
			UpdatedAt:      now,
		},
	})

	// 1. Fail closed 501 when PlanVulnPatchFn / ApplyVulnPatchFn are nil.
	srvUnwired := New(Deps{
		Config: &config.Config{Web: config.WebConfig{AuthToken: "patch-tok"}},
		Store:  st,
	})
	defer srvUnwired.Close()
	req501 := httptest.NewRequest(http.MethodPost, "/api/vulns/v-brotli-1/patch-plan", nil)
	req501.Header.Set("Authorization", "Bearer patch-tok")
	rr501 := httptest.NewRecorder()
	srvUnwired.Handler().ServeHTTP(rr501, req501)
	if rr501.Code != http.StatusNotImplemented {
		t.Fatalf("unwired patch-plan status = %d, want 501", rr501.Code)
	}

	// 2. Wired handlers return plan & apply JSON cleanly and 404 on unknown ID.
	srv := New(Deps{
		Config: &config.Config{Web: config.WebConfig{AuthToken: "patch-tok"}},
		Store:  st,
		PlanVulnPatchFn: func(_ context.Context, vulnID string) (*core.VulnPatchPlan, error) {
			if vulnID == "missing" {
				return nil, core.ErrNotFound
			}
			return &core.VulnPatchPlan{
				VulnID:           vulnID,
				NodeID:           "msk-node-1",
				CVE:              "CVE-2026-111497",
				Package:          "brotli",
				CanPatch:         true,
				SafeToApply:      true,
				RiskLevel:        "low",
				Verdict:          "safe_patch",
				AnalyzedBy:       "llm",
				ResolvedPackages: []string{"libbrotli1", "brotli"},
				Summary:          "Safe targeted security patch for brotli.",
			}, nil
		},
		ApplyVulnPatchFn: func(ctx context.Context, vulnID string) (*core.VulnPatchResult, error) {
			_ = st.UpdateVulnStatus(ctx, vulnID, core.VulnStatusFixed)
			return &core.VulnPatchResult{
				OK:               true,
				VulnID:           vulnID,
				NodeID:           "msk-node-1",
				Package:          "brotli",
				PackageManager:   "apt-get",
				ResolvedPackages: []string{"libbrotli1", "brotli"},
				Upgraded:         true,
				ActionID:         "act-patch-1",
				FixedVulnIDs:     []string{vulnID},
				FixedCount:       1,
				PostCheckOK:      true,
				PostCheckSummary: "All 3 active service(s) remained healthy · rescan verified 1 fixed CVE(s)",
			}, nil
		},
	})
	defer srv.Close()

	req404 := httptest.NewRequest(http.MethodPost, "/api/vulns/missing/patch-plan", nil)
	req404.Header.Set("Authorization", "Bearer patch-tok")
	rr404 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr404, req404)
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("missing patch-plan status = %d, want 404", rr404.Code)
	}

	reqPlan := httptest.NewRequest(http.MethodPost, "/api/vulns/v-brotli-1/patch-plan", nil)
	reqPlan.Header.Set("Authorization", "Bearer patch-tok")
	rrPlan := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrPlan, reqPlan)
	if rrPlan.Code != http.StatusOK {
		t.Fatalf("patch-plan status = %d, body=%s", rrPlan.Code, rrPlan.Body.String())
	}
	var gotPlan core.VulnPatchPlan
	if err := json.Unmarshal(rrPlan.Body.Bytes(), &gotPlan); err != nil || !gotPlan.CanPatch || gotPlan.AnalyzedBy != "llm" {
		t.Fatalf("unexpected plan response: %+v err=%v", gotPlan, err)
	}

	reqApply := httptest.NewRequest(http.MethodPost, "/api/vulns/v-brotli-1/patch", nil)
	reqApply.Header.Set("Authorization", "Bearer patch-tok")
	rrApply := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrApply, reqApply)
	if rrApply.Code != http.StatusOK {
		t.Fatalf("patch apply status = %d, body=%s", rrApply.Code, rrApply.Body.String())
	}
	var gotRes core.VulnPatchResult
	if err := json.Unmarshal(rrApply.Body.Bytes(), &gotRes); err != nil || !gotRes.OK || !gotRes.Upgraded || gotRes.FixedCount != 1 {
		t.Fatalf("unexpected apply response: %+v err=%v", gotRes, err)
	}
	if !strings.Contains(gotRes.PostCheckSummary, "rescan verified 1") {
		t.Fatalf("unexpected PostCheckSummary: %q", gotRes.PostCheckSummary)
	}
}

type stubUnlockableCloudCtrl struct{}

func (s stubUnlockableCloudCtrl) ProviderName() string { return "hetzner" }
func (s stubUnlockableCloudCtrl) PowerOff(context.Context, core.NodeInfo) error {
	return nil
}
func (s stubUnlockableCloudCtrl) Suspend(context.Context, core.NodeInfo) error { return nil }
func (s stubUnlockableCloudCtrl) FirewallLock(context.Context, core.NodeInfo) error {
	return nil
}
func (s stubUnlockableCloudCtrl) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "snap-1", nil
}
func (s stubUnlockableCloudCtrl) FirewallLockWithSnapshot(context.Context, core.NodeInfo) (string, error) {
	return `{"lock_firewall_id":321}`, nil
}

type stubUnlockableWithUnlock struct{ stubUnlockableCloudCtrl }

func (s stubUnlockableWithUnlock) FirewallUnlock(context.Context, string, string) error {
	return nil
}

func TestV053WebVulnPatchPlanGuardsAndCloudLockUndo(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()
	_ = st.UpsertNode(context.Background(), &core.NodeInfo{
		ID: "edge-cloud", Name: "edge-cloud", Status: core.NodeStatusOnline, CloudProvider: "hetzner", CloudInstanceID: "inst-1",
	})
	_ = st.UpsertVulnsBatch(context.Background(), []core.VulnFinding{
		{ID: "v-dup", NodeID: "edge-cloud", Pkg: "openssl", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-1", NodeID: "edge-cloud", Pkg: "openssl", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-2", NodeID: "edge-cloud", Pkg: "curl", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-3", NodeID: "edge-cloud", Pkg: "zlib1g", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
	})

	started := make(chan struct{}, 4)
	release := make(chan struct{})
	srv := New(Deps{
		Config:          &config.Config{Web: config.WebConfig{AuthToken: "tok-v053"}},
		Store:           st,
		CloudController: stubUnlockableWithUnlock{},
		PlanVulnPatchFn: func(_ context.Context, vulnID string) (*core.VulnPatchPlan, error) {
			if vulnID == "v-dup" || vulnID == "v-1" || vulnID == "v-2" {
				started <- struct{}{}
				<-release
			}
			return &core.VulnPatchPlan{VulnID: vulnID, NodeID: "edge-cloud", Package: "openssl", CanPatch: true}, nil
		},
	})
	defer srv.Close()

	// 1. Concurrent request for the SAME vuln ID returns 409 Conflict; 3rd concurrent different ID returns 429!
	var wg sync.WaitGroup
	wg.Add(2)
	for _, vid := range []string{"v-dup", "v-1"} {
		go func(id string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/vulns/"+id+"/patch-plan", nil)
			req.Header.Set("Authorization", "Bearer tok-v053")
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
		}(vid)
	}
	<-started
	<-started

	reqDup := httptest.NewRequest(http.MethodPost, "/api/vulns/v-dup/patch-plan", nil)
	reqDup.Header.Set("Authorization", "Bearer tok-v053")
	rrDup := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDup, reqDup)
	if rrDup.Code != http.StatusConflict {
		t.Fatalf("duplicate in-flight patch-plan status = %d, want 409", rrDup.Code)
	}

	reqSem := httptest.NewRequest(http.MethodPost, "/api/vulns/v-3/patch-plan", nil)
	reqSem.Header.Set("Authorization", "Bearer tok-v053")
	rrSem := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrSem, reqSem)
	if rrSem.Code != http.StatusTooManyRequests {
		t.Fatalf("semaphore saturated patch-plan status = %d, want 429", rrSem.Code)
	}
	close(release)
	wg.Wait()

	// 2. Burst exhaustion triggers 429 rate limiter cleanly.
	var sawRate429 bool
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/vulns/v-2/patch-plan", nil)
		req.Header.Set("Authorization", "Bearer tok-v053")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code == http.StatusTooManyRequests {
			sawRate429 = true
			break
		}
	}
	if !sawRate429 {
		t.Fatal("expected patch-plan rate limiter to return 429 after burst exhausted")
	}

	// 3. handleNodeCloudAction("firewall_lock") records 24h UndoExpiresAt + lock snapshot when CloudUnlocker is implemented.
	reqCloud := httptest.NewRequest(http.MethodPost, "/api/nodes/edge-cloud/cloud", strings.NewReader(`{"action":"firewall_lock"}`))
	reqCloud.Header.Set("Authorization", "Bearer tok-v053")
	rrCloud := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrCloud, reqCloud)
	if rrCloud.Code != http.StatusOK {
		t.Fatalf("cloud firewall_lock status = %d body=%s", rrCloud.Code, rrCloud.Body.String())
	}
	acts, _ := st.ListActions(context.Background(), "", "edge-cloud", 5)
	if len(acts) != 1 || acts[0].ActionType != "cloud_firewall_lock" || acts[0].UndoExpiresAt == nil || !strings.Contains(acts[0].SnapshotJSON, "321") {
		t.Fatalf("expected undoable cloud_firewall_lock with snapshot & 24h UndoExpiresAt, got %+v", acts)
	}
}
