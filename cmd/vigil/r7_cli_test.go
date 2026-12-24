//go:build linux

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/app"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func TestKeylessLocalLLMDetectionHelpers(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.ProviderConfig
		want bool
	}{
		{name: "ollama keyless", cfg: config.ProviderConfig{Preset: "ollama"}, want: true},
		{name: "vllm keyless", cfg: config.ProviderConfig{Preset: "vllm"}, want: true},
		{name: "lmstudio keyless", cfg: config.ProviderConfig{Preset: "lmstudio"}, want: true},
		{name: "local keyless", cfg: config.ProviderConfig{Preset: "local"}, want: true},
		{name: "custom loopback ipv4", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "http://127.0.0.1:11434/v1"}, want: true},
		{name: "custom localhost", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "http://localhost:8000/v1"}, want: true},
		{name: "custom loopback ipv6", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "http://[::1]:1234/v1"}, want: true},
		{name: "openrouter no key", cfg: config.ProviderConfig{Preset: "openrouter", BaseURL: "https://openrouter.ai/api/v1"}, want: false},
		{name: "openrouter with key", cfg: config.ProviderConfig{Preset: "openrouter", BaseURL: "https://openrouter.ai/api/v1", APIKey: "sk-or-test"}, want: true},
		{name: "custom remote no key", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "https://api.example.com/v1"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasConfiguredLLM(tc.cfg); got != tc.want {
				t.Fatalf("hasConfiguredLLM(%+v) = %v, want %v", tc.cfg, got, tc.want)
			}
		})
	}
}

func TestRunDoctorKeylessLocalLLMConnectivity(t *testing.T) {
	// Mock local hub TCP listener so node-role doctor doesn't require PostgreSQL.
	hubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hub: %v", err)
	}
	defer hubLn.Close()
	go func() {
		for {
			c, aErr := hubLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var llmHits atomic.Int32
	var llmFail atomic.Bool
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		if llmFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"model loading"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"pong"}}],"usage":{"prompt_tokens":2,"completion_tokens":1}}`))
	}))
	defer llmSrv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "ollama-doctor.yaml")
	dataDir := filepath.Join(tmp, "data")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "doc-local-llm"
	cfg.DataDir = dataDir
	cfg.Hub.URL = "wss://" + hubLn.Addr().String()
	keyPath := app.NodeKeyPath(cfg)
	cfg.Hub.KeyPath = keyPath
	if _, _, kErr := hub.LoadOrCreateKeyPair(keyPath); kErr != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", kErr)
	}
	_ = os.Chmod(keyPath, 0o600)

	if err := cfg.ApplyPreset("ollama"); err != nil {
		t.Fatalf("ApplyPreset ollama: %v", err)
	}
	cfg.Provider.BaseURL = llmSrv.URL + "/v1"
	cfg.Provider.APIKey = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	if err := runDoctor(cfgPath); err != nil {
		t.Fatalf("expected runDoctor to succeed with reachable keyless ollama LLM, got: %v", err)
	}
	if llmHits.Load() < 1 {
		t.Fatalf("expected runDoctor to probe keyless local LLM endpoint, got 0 requests")
	}

	// When the local LLM fails, runDoctor must detect and report failure (not silently skip).
	llmFail.Store(true)
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected runDoctor to fail when keyless local LLM returns 503")
	}
}

func TestRunHuntKeylessLocalLLMRunsAgentInsteadOfFallback(t *testing.T) {
	var llmHits atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Return clean JSON verdict so agent finishes quickly with zero suspicious findings.
		resp := map[string]any{
			"id": "chatcmpl-hunt-1",
			"choices": []map[string]any{
				{
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"benign","severity":"info","title":"Clean host","summary":"No suspicious findings.","recommended_action":"observe"}`,
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 15},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer llmSrv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hunt-ollama.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "hunt-local-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := cfg.ApplyPreset("ollama"); err != nil {
		t.Fatalf("ApplyPreset ollama: %v", err)
	}
	cfg.Provider.BaseURL = llmSrv.URL + "/v1"
	cfg.Provider.APIKey = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	origBuild := huntBuildSubsystems
	defer func() { huntBuildSubsystems = origBuild }()
	huntBuildSubsystems = func(_ context.Context, c *config.Config, _ string, _ bool) (*app.Subsystems, error) {
		mem := store.NewMemoryStore()
		b := bus.New()
		guard := policy.NewGuard(c)
		reg := tools.NewRegistry(tools.Deps{Guard: guard})
		return &app.Subsystems{
			Config:   c,
			Store:    mem,
			Bus:      b,
			Guard:    guard,
			Registry: reg,
		}, nil
	}

	if err := runHunt(cfgPath); err != nil {
		t.Fatalf("runHunt with keyless ollama failed: %v", err)
	}
	if llmHits.Load() < 1 {
		t.Fatalf("expected runHunt to call keyless local LLM instead of falling back to runScan, got 0 LLM requests")
	}
}

type fakeSetCloudStore struct {
	nodes map[string]*core.NodeInfo
}

func (f *fakeSetCloudStore) SetNodeCloudBinding(_ context.Context, nodeID, provider, instanceID string) error {
	n, ok := f.nodes[nodeID]
	if !ok {
		return core.ErrNotFound
	}
	n.CloudProvider = provider
	n.CloudInstanceID = instanceID
	return nil
}

func (f *fakeSetCloudStore) GetNode(_ context.Context, id string) (*core.NodeInfo, error) {
	n, ok := f.nodes[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := *n
	return &cp, nil
}

func (f *fakeSetCloudStore) Close() error { return nil }

func TestRunNodesSetCloudHTTPAndFallback(t *testing.T) {
	// 1. Flag validation checks.
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", nil); err == nil {
		t.Fatalf("expected error on missing args")
	}
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", []string{"node-1", "--provider", "aws", "--instance", "i-123"}); err == nil {
		t.Fatalf("expected error on unsupported cloud provider")
	}
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", []string{"node-1", "--provider", "hetzner"}); err == nil {
		t.Fatalf("expected error on missing --instance")
	}
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", []string{"node-1", "--clear", "--provider", "hetzner"}); err == nil {
		t.Fatalf("expected error when combining --clear with --provider")
	}

	// 2. HTTP primary path against mock Hub Web API.
	var (
		gotMethod, gotPath, gotAuth string
		gotBody                     map[string]string
		calls                       int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotBody = map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"node":{"id":"edge-eu-1","cloud_provider":"hetzner","cloud_instance_id":"123456"}}`))
	}))
	defer srv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Web.Listen = strings.TrimPrefix(srv.URL, "http://")
	cfg.Web.AuthToken = "hub-cloud-tok"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save hub config: %v", err)
	}

	if err := runNodes(cfgPath, []string{"set-cloud", "edge-eu-1", "--provider", "hetzner", "--instance", "123456"}); err != nil {
		t.Fatalf("runNodes set-cloud HTTP failed: %v", err)
	}
	if calls != 1 || gotMethod != http.MethodPost || gotPath != "/api/nodes/edge-eu-1/cloud" || gotAuth != "Bearer hub-cloud-tok" {
		t.Fatalf("unexpected HTTP request: calls=%d method=%s path=%s auth=%s", calls, gotMethod, gotPath, gotAuth)
	}
	if gotBody["provider"] != "hetzner" || gotBody["instance_id"] != "123456" {
		t.Fatalf("unexpected JSON body: %+v", gotBody)
	}

	// 3. --clear sends empty strings over HTTP.
	if err := runNodes(cfgPath, []string{"set-cloud", "edge-eu-1", "--clear"}); err != nil {
		t.Fatalf("runNodes set-cloud --clear failed: %v", err)
	}
	if gotBody["provider"] != "" || gotBody["instance_id"] != "" {
		t.Fatalf("expected empty provider/instance_id on --clear, got %+v", gotBody)
	}

	// 4. Reject on role=node.
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	nodeCfg := config.DefaultConfig()
	nodeCfg.Role = core.RoleNode
	nodeCfg.DataDir = filepath.Join(tmp, "node-data")
	_ = nodeCfg.Save(nodeCfgPath)
	if err := runNodes(nodeCfgPath, []string{"set-cloud", "edge-eu-1", "--provider", "proxmox", "--instance", "pve1/qemu/100"}); err == nil {
		t.Fatalf("expected nodes set-cloud to be rejected on role=node")
	}

	// 5. Offline PostgreSQL fallback when hub daemon is unreachable.
	cfg.Web.Listen = "127.0.0.1:1"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save offline hub config: %v", err)
	}
	fakeSt := &fakeSetCloudStore{
		nodes: map[string]*core.NodeInfo{
			"edge-offline": {ID: "edge-offline", Name: "edge-offline"},
		},
	}
	origPrimary := setCloudPrimaryTimeout
	origFallback := setCloudFallbackTimeout
	origOpen := setCloudStoreOpenFn
	defer func() {
		setCloudPrimaryTimeout = origPrimary
		setCloudFallbackTimeout = origFallback
		setCloudStoreOpenFn = origOpen
	}()
	setCloudPrimaryTimeout = 200 * time.Millisecond
	setCloudFallbackTimeout = 5 * time.Second
	setCloudStoreOpenFn = func(ctx context.Context, _ string) (setCloudStore, error) {
		if ctx.Err() != nil {
			t.Fatalf("fallback context already canceled: %v", ctx.Err())
		}
		return fakeSt, nil
	}

	if err := runNodes(cfgPath, []string{"set-cloud", "edge-offline", "--provider=proxmox", "--instance=pve1/qemu/202"}); err != nil {
		t.Fatalf("runNodes set-cloud offline fallback failed: %v", err)
	}
	if fakeSt.nodes["edge-offline"].CloudProvider != "proxmox" || fakeSt.nodes["edge-offline"].CloudInstanceID != "pve1/qemu/202" {
		t.Fatalf("offline store node = (%q, %q), want (proxmox, pve1/qemu/202)",
			fakeSt.nodes["edge-offline"].CloudProvider, fakeSt.nodes["edge-offline"].CloudInstanceID)
	}
}
