package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/store"
)

func TestV052AutonomyEndpointsAndOverviewField(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-auto-web"
	cfg.Web.AuthToken = "tok-v052-web"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: evBus,
		OnConfigUpdate: func(updated *config.Config) error {
			return updated.Save(cfgPath)
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated requests rejected (401).
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/autonomy", ""},
		{http.MethodPost, "/api/autonomy", `{"autonomous_mode":true}`},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401", tc.method, tc.path, resp.StatusCode)
		}
	}

	doAuth := func(method, path, body string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok-v052-web")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		resp.Body.Close()
		return resp, m
	}

	// 2. Initial state is false across /api/autonomy and /api/overview.
	r1, g1 := doAuth(http.MethodGet, "/api/autonomy", "")
	if r1.StatusCode != http.StatusOK || g1["autonomous_mode"] != false {
		t.Fatalf("GET /api/autonomy = (%d, %+v), want 200 false", r1.StatusCode, g1)
	}
	rOv1, ov1 := doAuth(http.MethodGet, "/api/overview", "")
	if rOv1.StatusCode != http.StatusOK || ov1["autonomous_mode"] != false {
		t.Fatalf("GET /api/overview autonomous_mode = (%d, %v), want 200 false", rOv1.StatusCode, ov1["autonomous_mode"])
	}

	// 3. Invalid payloads return 400.
	for _, bad := range []string{`{}`, `{bad`, `{"autonomous_mode":true,"enabled":false}`} {
		rBad, _ := doAuth(http.MethodPost, "/api/autonomy", bad)
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/autonomy %s = %d, want 400", bad, rBad.StatusCode)
		}
	}

	// 4. Enable Autonomous Mode via POST /api/autonomy -> persists, audits, updates /api/overview, emits SSE.
	rEnable, resEnable := doAuth(http.MethodPost, "/api/autonomy", `{"autonomous_mode":true}`)
	if rEnable.StatusCode != http.StatusOK || resEnable["autonomous_mode"] != true || resEnable["ok"] != true {
		t.Fatalf("POST /api/autonomy enable = (%d, %+v)", rEnable.StatusCode, resEnable)
	}
	reloaded, err := config.Load(cfgPath)
	if err != nil || !reloaded.Policy.AutonomousMode {
		t.Fatalf("expected config on disk to persist autonomous_mode=true, err=%v cfg=%+v", err, reloaded)
	}
	_, ov2 := doAuth(http.MethodGet, "/api/overview", "")
	if ov2["autonomous_mode"] != true {
		t.Fatalf("expected GET /api/overview autonomous_mode=true, got %+v", ov2)
	}
	actions, err := st.ListActions(ctx, "", "", 10)
	if err != nil || len(actions) == 0 || actions[0].ActionType != "autonomy_toggle" {
		t.Fatalf("expected autonomy_toggle audit action saved, got %+v err=%v", actions, err)
	}
	select {
	case ev := <-subCh:
		if ev.Type != "autonomy_updated" {
			t.Fatalf("expected autonomy_updated SSE event, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for autonomy_updated SSE event")
	}

	// 5. Disable via alias `enabled: false`.
	rDisable, resDisable := doAuth(http.MethodPost, "/api/autonomy", `{"enabled":false}`)
	if rDisable.StatusCode != http.StatusOK || resDisable["autonomous_mode"] != false {
		t.Fatalf("POST /api/autonomy disable = (%d, %+v)", rDisable.StatusCode, resDisable)
	}

	// 6. AI Mode REST endpoints (/api/ai-mode, /api/overview, PUT /api/providers).
	for _, unauthReq := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/ai-mode", ""},
		{http.MethodPost, "/api/ai-mode", `{"ai_mode":"eco"}`},
	} {
		req, _ := http.NewRequest(unauthReq.method, ts.URL+unauthReq.path, strings.NewReader(unauthReq.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401", unauthReq.method, unauthReq.path, resp.StatusCode)
		}
	}

	rMode0, gMode0 := doAuth(http.MethodGet, "/api/ai-mode", "")
	if rMode0.StatusCode != http.StatusOK || gMode0["ai_mode"] != "balanced" {
		t.Fatalf("GET /api/ai-mode = (%d, %+v), want 200 balanced", rMode0.StatusCode, gMode0)
	}
	for _, bad := range []string{`{}`, `{"ai_mode":"turbo"}`, `{"ai_mode":"eco","mode":"deep"}`} {
		rBad, _ := doAuth(http.MethodPost, "/api/ai-mode", bad)
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/ai-mode %s = %d, want 400", bad, rBad.StatusCode)
		}
	}
	rEco, resEco := doAuth(http.MethodPost, "/api/ai-mode", `{"ai_mode":"eco"}`)
	if rEco.StatusCode != http.StatusOK || resEco["ai_mode"] != "eco" || resEco["ok"] != true {
		t.Fatalf("POST /api/ai-mode eco = (%d, %+v)", rEco.StatusCode, resEco)
	}
	_, ovEco := doAuth(http.MethodGet, "/api/overview", "")
	if ovEco["ai_mode"] != "eco" {
		t.Fatalf("expected /api/overview ai_mode=eco, got %+v", ovEco)
	}
	rProv, resProv := doAuth(http.MethodPut, "/api/providers", `{"ai_mode":"deep"}`)
	if rProv.StatusCode != http.StatusOK || resProv["ai_mode"] != "deep" {
		t.Fatalf("PUT /api/providers ai_mode=deep = (%d, %+v)", rProv.StatusCode, resProv)
	}
	reloaded2, err := config.Load(cfgPath)
	if err != nil || reloaded2.Provider.AIMode != "deep" {
		t.Fatalf("expected persisted ai_mode=deep, err=%v cfg=%+v", err, reloaded2)
	}
}
