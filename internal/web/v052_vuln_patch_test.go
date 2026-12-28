package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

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
