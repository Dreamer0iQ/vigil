package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/web"
)

func TestBuildSubsystemsRegistersCronCollectorAcrossRoles(t *testing.T) {
	ctx := context.Background()
	for _, role := range []core.Role{core.RoleSolo, core.RoleHub, core.RoleNode} {
		t.Run(string(role), func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.DefaultConfig()
			cfg.Role = role
			cfg.NodeName = "node-" + string(role)
			cfg.DataDir = dir

			sub, err := BuildSubsystems(ctx, cfg, filepath.Join(dir, "config.yaml"), false)
			if err != nil {
				t.Fatalf("BuildSubsystems(%s): %v", role, err)
			}
			defer sub.Close()

			if sub.Cron == nil {
				t.Fatalf("BuildSubsystems(%s): sub.Cron is nil", role)
			}
			if sub.Cron.Name() != "cron" {
				t.Fatalf("Cron.Name() = %q, want cron", sub.Cron.Name())
			}
			if sub.Cron.Interval() != 5*time.Minute {
				t.Fatalf("Cron.Interval() = %v, want 5m", sub.Cron.Interval())
			}
			if sub.Manager == nil {
				t.Fatalf("BuildSubsystems(%s): sub.Manager is nil", role)
			}
		})
	}
}

func TestCollectNodeSnapshotAndLoopsIncludeCronJobs(t *testing.T) {
	ctx := context.Background()

	// 1. Nil-safe when sub == nil or sub.Cron == nil.
	nilSnap := collectNodeSnapshot(ctx, "", nil)
	if nilSnap == nil || nilSnap.NodeID != "local" || nilSnap.CronJobs != nil {
		t.Fatalf("collectNodeSnapshot(nil) = %+v", nilSnap)
	}
	noCronSnap := collectNodeSnapshot(ctx, "edge-empty", &Subsystems{})
	if noCronSnap == nil || noCronSnap.NodeID != "edge-empty" || noCronSnap.CronJobs != nil {
		t.Fatalf("collectNodeSnapshot(no Cron) = %+v", noCronSnap)
	}

	// 2. Populates CronJobs via CronCollector.Snapshot and persists locally via persistLocalSnapshotLoop.
	st := store.NewMemoryStore()
	defer st.Close()

	cronCol := collector.NewCronCollector("hub-cron-1", 5*time.Minute)
	sub := &Subsystems{
		Store: st,
		Cron:  cronCol,
	}

	snap := collectNodeSnapshot(ctx, "hub-cron-1", sub)
	if snap.NodeID != "hub-cron-1" || snap.CronJobs == nil {
		t.Fatalf("expected non-nil CronJobs slice from CronCollector.Snapshot, got %+v", snap)
	}

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		persistLocalSnapshotLoop(loopCtx, "hub-cron-1", sub, 10*time.Millisecond, time.Hour)
	}()

	deadline := time.Now().Add(2 * time.Second)
	var saved *core.NodeSnapshot
	for time.Now().Before(deadline) {
		if s, err := st.GetNodeSnapshot(ctx, "hub-cron-1"); err == nil && s != nil {
			saved = s
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	if saved == nil {
		t.Fatal("persistLocalSnapshotLoop did not save local node snapshot to Store")
	}
	if saved.NodeID != "hub-cron-1" {
		t.Fatalf("saved snapshot NodeID = %q, want hub-cron-1", saved.NodeID)
	}

	// 3. telemetrySyncLoop populates CronJobs on pushed snapshot.
	sender := &mockTelemetrySender{ch: make(chan struct{}, 1)}
	syncCtx, syncCancel := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		telemetrySyncLoop(syncCtx, "edge-cron-1", sender, &Subsystems{Cron: cronCol}, 10*time.Millisecond, time.Hour)
	}()

	select {
	case <-sender.ch:
	case <-time.After(2 * time.Second):
		syncCancel()
		t.Fatal("timed out waiting for telemetrySyncLoop push")
	}
	syncCancel()
	<-syncDone

	sender.mu.Lock()
	pushedSnap := sender.snap
	sender.mu.Unlock()
	if pushedSnap == nil || pushedSnap.NodeID != "edge-cron-1" || pushedSnap.CronJobs == nil {
		t.Fatalf("telemetrySyncLoop pushed snap = %+v, want non-nil CronJobs", pushedSnap)
	}
}

func TestWebAppConfigUpdateConcurrentNoDeadlockOrClobber(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-cfg-e2e"
	cfg.Web.AuthToken = "e2e-cfg-tok"
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Provider.Model = "initial-model"
	cfg.Provider.APIKey = "sk-e2e-initial-123456"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save initial config: %v", err)
	}

	st := store.NewMemoryStore()
	defer st.Close()
	router := llm.NewRouter(cfg.Provider, st)
	a := &App{
		cfg:     cfg,
		cfgPath: cfgPath,
		router:  router,
		sub: &Subsystems{
			Store:    st,
			Redactor: policy.NewRedactor(),
		},
	}

	// Wire real App.buildWebDeps() into web.New — ConfigMu == &a.cfgMu and OnConfigUpdate == a.handleConfigUpdate.
	webSrv := web.New(a.buildWebDeps())
	defer webSrv.Close()
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	putModel := func(model string) int {
		body, _ := json.Marshal(map[string]any{"model": model})
		req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/providers", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer e2e-cfg-tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PUT /api/providers: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Concurrent valid PUTs must complete cleanly without deadlocking on a.cfgMu.
	models := []string{"model-alpha", "model-beta", "model-gamma", "model-delta"}
	var wg sync.WaitGroup
	wg.Add(len(models))
	for _, m := range models {
		m := m
		go func() {
			defer wg.Done()
			if code := putModel(m); code != http.StatusOK {
				t.Errorf("PUT /api/providers model=%s status=%d, want 200", m, code)
			}
		}()
	}
	wg.Wait()

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	a.cfgMu.RLock()
	memModel := a.cfg.Provider.Model
	a.cfgMu.RUnlock()
	if loaded.Provider.Model != memModel {
		t.Fatalf("disk model %q != memory model %q", loaded.Provider.Model, memModel)
	}
	if routerModel := router.Status(context.Background()).Model; routerModel != memModel {
		t.Fatalf("router model %q != memory model %q", routerModel, memModel)
	}

	// 2. Subsequent failing save (unwritable directory path) MUST NOT clobber memory or router.
	a.cfgUpdateMu.Lock()
	a.cfgPath = dir // directory causes Save() to fail
	a.cfgUpdateMu.Unlock()

	if code := putModel("should-fail-model"); code != http.StatusInternalServerError {
		t.Fatalf("failing PUT status = %d, want 500", code)
	}
	a.cfgMu.RLock()
	afterFailModel := a.cfg.Provider.Model
	a.cfgMu.RUnlock()
	if afterFailModel != memModel {
		t.Fatalf("failed save mutated a.cfg: got %q, want %q", afterFailModel, memModel)
	}
	if routerModel := router.Status(context.Background()).Model; routerModel != memModel {
		t.Fatalf("failed save mutated router: got %q, want %q", routerModel, memModel)
	}
}

func TestBuildWebHTTPServerSetsReadTimeout(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.Listen = "127.0.0.1:9090"

	srv, scheme, err := buildWebHTTPServer(cfg, http.NewServeMux())
	if err != nil {
		t.Fatalf("buildWebHTTPServer: %v", err)
	}
	if scheme != "http" {
		t.Fatalf("scheme = %q, want http", scheme)
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 30*time.Second {
		t.Fatalf("ReadTimeout = %v, want 30s", srv.ReadTimeout)
	}
}
