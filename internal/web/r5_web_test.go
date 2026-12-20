package web

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestEmbeddedStaticServesSplitChunksAndCSS(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "static-chunk-tok"
	srv := New(Deps{Config: cfg})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	entries, err := fs.ReadDir(srv.staticSub, ".")
	if err != nil {
		t.Fatalf("read embedded static dir: %v", err)
	}

	var foundAppJS, foundAppCSS, foundGraphChunk, foundXYFlowChunk bool
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		switch {
		case name == "app.js":
			foundAppJS = true
		case name == "app.css":
			foundAppCSS = true
		case strings.HasPrefix(name, "chunk-") && strings.Contains(name, "GraphView") && strings.HasSuffix(name, ".js"):
			foundGraphChunk = true
		case strings.HasPrefix(name, "chunk-") && strings.Contains(name, "xyflow") && strings.HasSuffix(name, ".js"):
			foundXYFlowChunk = true
		}

		if strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css") {
			resp, err := http.Get(ts.URL + "/static/" + name)
			if err != nil {
				t.Fatalf("GET /static/%s: %v", name, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /static/%s = %d, want 200", name, resp.StatusCode)
			}
			if len(body) == 0 {
				t.Fatalf("GET /static/%s returned empty body", name)
			}
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.HasSuffix(name, ".js") && !strings.Contains(ct, "javascript") {
				t.Fatalf("GET /static/%s Content-Type = %q, want javascript", name, ct)
			}
			if strings.HasSuffix(name, ".css") && !strings.Contains(ct, "text/css") {
				t.Fatalf("GET /static/%s Content-Type = %q, want text/css", name, ct)
			}
		}
	}

	if !foundAppJS || !foundAppCSS {
		t.Fatalf("missing base assets: app.js=%v app.css=%v", foundAppJS, foundAppCSS)
	}
	if !foundGraphChunk || !foundXYFlowChunk {
		t.Fatalf("expected split lazy chunks in embedded static FS: graph=%v xyflow=%v", foundGraphChunk, foundXYFlowChunk)
	}
}

func TestOverviewUsesCountOpenVulnsBySeverityWithoutListVulns(t *testing.T) {
	ctx := context.Background()
	spy := &spyMetricsStore{MemoryStore: store.NewMemoryStore()}
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "ov-kev", NodeID: "edge-1", CVE: "CVE-2026-1001", KEV: true, CVSS: 9.1, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "ov-med", NodeID: "edge-1", CVE: "CVE-2026-1002", CVSS: 5.0, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "ov-acc", NodeID: "edge-1", CVE: "CVE-2026-1003", KEV: true, CVSS: 9.8, Status: core.VulnStatusAccepted,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "overview-r5-tok"
	srv := New(Deps{Config: cfg, Store: spy})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/overview", "overview-r5-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if payload["open_vulns"] != float64(2) || payload["kev_vulns"] != float64(1) || payload["actionable_vulns"] != float64(1) {
		t.Fatalf("unexpected overview vuln counts: open=%v kev=%v actionable=%v",
			payload["open_vulns"], payload["kev_vulns"], payload["actionable_vulns"])
	}
	if got := spy.listVulnsCalls.Load(); got != 0 {
		t.Fatalf("expected 0 ListVulns calls on /api/overview, got %d", got)
	}
	if got := spy.countOpenVulnsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 CountOpenVulnsBySeverity call on /api/overview, got %d", got)
	}
}
