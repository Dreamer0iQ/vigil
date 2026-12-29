package web

import (
	"bytes"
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
	"vigil/internal/store"
)

func TestHandleTestProviderDraftInheritanceValidationAndFallback(t *testing.T) {
	var llmHits, otherHits atomic.Int32
	var gotAuth string
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-test","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer mockLLM.Close()

	var otherAuth string
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		otherAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-local","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer otherSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-v030"
	cfg.Provider.Preset = "custom"
	cfg.Provider.BaseURL = mockLLM.URL
	cfg.Provider.Model = "saved-model"
	cfg.Provider.APIKey = "sk-saved-secret"

	var fallbackHits atomic.Int32
	srv := New(Deps{
		Config:      cfg,
		AgentEngine: &fakeAgent{},
		TestLLMFn: func(_ context.Context) error {
			fallbackHits.Add(1)
			return nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doPost := func(raw []byte) (int, map[string]any) {
		var reader *bytes.Reader
		if raw != nil {
			reader = bytes.NewReader(raw)
		} else {
			reader = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/providers/test", reader)
		req.Header.Set("Authorization", "Bearer tok-v030")
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// (a) Same preset + same host:port inherits saved API key cleanly.
	sameBody, _ := json.Marshal(map[string]string{
		"preset":   "custom",
		"base_url": mockLLM.URL,
		"model":    "draft-model",
	})
	code, res := doPost(sameBody)
	if code != http.StatusOK || res["ok"] != true || llmHits.Load() != 1 || gotAuth != "Bearer sk-saved-secret" {
		t.Fatalf("same-endpoint draft failed: code=%d res=%+v hits=%d auth=%q", code, res, llmHits.Load(), gotAuth)
	}

	// (b) Changed non-loopback base_url with omitted api_key MUST NOT inherit/leak saved key.
	diffURLBody, _ := json.Marshal(map[string]string{
		"preset":   "custom",
		"base_url": "https://other.example.com/v1",
		"model":    "draft-model",
	})
	_, resB := doPost(diffURLBody)
	if resB["ok"] != false || !strings.Contains(stringValue(resB["error"]), "enter an API key") {
		t.Fatalf("expected changed non-loopback base_url blocked without leaking key: res=%+v", resB)
	}

	// (b2) Changed loopback base_url is allowed keyless, and MUST NOT leak saved Authorization header.
	diffLoopbackBody, _ := json.Marshal(map[string]string{
		"preset":   "custom",
		"base_url": otherSrv.URL,
		"model":    "local-model",
	})
	_, resB2 := doPost(diffLoopbackBody)
	if resB2["ok"] != true || otherHits.Load() != 1 || otherAuth != "" {
		t.Fatalf("expected keyless loopback test without leaking saved key: res=%+v hits=%d auth=%q", resB2, otherHits.Load(), otherAuth)
	}

	// (c) Changed preset with omitted api_key MUST NOT inherit/leak saved key.
	diffPresetBody := []byte(`{"preset":"deepseek","model":"deepseek-chat"}`)
	_, resC := doPost(diffPresetBody)
	if resC["ok"] != false || !strings.Contains(stringValue(resC["error"]), "enter an API key") {
		t.Fatalf("expected changed preset blocked without leaking key: res=%+v", resC)
	}

	// (d) Invalid scheme rejected; empty body falls back to TestLLMFn.
	_, resD := doPost([]byte(`{"preset":"custom","base_url":"ftp://example.com","model":"m"}`))
	if resD["ok"] != false || !strings.Contains(stringValue(resD["error"]), "invalid base_url") {
		t.Fatalf("expected invalid base_url rejection, got %+v", resD)
	}
	codeE, _ := doPost(nil)
	if codeE != http.StatusOK || fallbackHits.Load() != 1 {
		t.Fatalf("expected empty body to invoke TestLLMFn once; code=%d fallback=%d", codeE, fallbackHits.Load())
	}
}

func TestUpdateProvidersCustomLoopbackZeroesPricingImmediately(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "prov-order-tok"

	// DefaultConfig applies openrouter preset ($0.15/$0.60/$0.003).
	if cfg.Provider.InputCostPerM == 0 || cfg.Provider.OutputCostPerM == 0 {
		t.Fatalf("expected non-zero initial openrouter pricing, got %+v", cfg.Provider)
	}

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Switching from openrouter to custom + loopback base_url in a single PUT must zero pricing immediately.
	resp := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-order-tok", map[string]any{
		"preset":   "custom",
		"base_url": "http://127.0.0.1:11434/v1",
		"model":    "qwen2.5:7b",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/providers status = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload["preset"] != "custom" {
		t.Fatalf("preset = %v, want custom", payload["preset"])
	}
	if payload["base_url"] != "http://127.0.0.1:11434/v1" {
		t.Fatalf("base_url = %v, want http://127.0.0.1:11434/v1", payload["base_url"])
	}
	if payload["input_cost_per_m"].(float64) != 0 || payload["output_cost_per_m"].(float64) != 0 || payload["cached_input_cost_per_m"].(float64) != 0 {
		t.Fatalf("expected $0 pricing for custom loopback endpoint, got in=%v out=%v cached=%v",
			payload["input_cost_per_m"], payload["output_cost_per_m"], payload["cached_input_cost_per_m"])
	}

	// Switching to a named preset (ollama) while providing an explicit custom HTTPS base_url must preserve the explicit base_url and $0 pricing.
	resp2 := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-order-tok", map[string]any{
		"preset":   "ollama",
		"base_url": "https://192.168.1.50:11434/v1",
		"model":    "qwen2.5:14b",
	})
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/providers (ollama) status = %d, want 200", resp2.StatusCode)
	}
	var payload2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&payload2); err != nil {
		t.Fatalf("decode response2: %v", err)
	}
	if payload2["preset"] != "ollama" || payload2["base_url"] != "https://192.168.1.50:11434/v1" {
		t.Fatalf("expected preset=ollama base_url=https://192.168.1.50:11434/v1, got preset=%v base_url=%v",
			payload2["preset"], payload2["base_url"])
	}
	if payload2["input_cost_per_m"].(float64) != 0 || payload2["output_cost_per_m"].(float64) != 0 {
		t.Fatalf("expected $0 pricing for ollama preset, got in=%v out=%v",
			payload2["input_cost_per_m"], payload2["output_cost_per_m"])
	}

	// Plaintext http:// on a non-loopback host must be rejected with 400 Bad Request.
	respBad := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-order-tok", map[string]any{
		"preset":   "ollama",
		"base_url": "http://192.168.1.50:11434/v1",
		"model":    "qwen2.5:14b",
	})
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT /api/providers non-loopback http:// status = %d, want 400", respBad.StatusCode)
	}
}

func TestUpdateProvidersConcurrentErrorDoesNotClobberSuccess(t *testing.T) {
	t.Run("concurrent_put_requests_serialized_no_rollback_clobber", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "cfg-race-tok"
		cfg.Provider.Preset = "openrouter"
		cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
		cfg.Provider.Model = "initial-model"
		cfg.Provider.APIKey = "sk-initial-key-123456"

		failStarted := make(chan struct{}, 1)
		failRelease := make(chan struct{})

		srv := New(Deps{
			Config: cfg,
			OnConfigUpdate: func(updated *config.Config) error {
				if updated.Provider.Model == "failing-model" {
					select {
					case failStarted <- struct{}{}:
					default:
					}
					<-failRelease
					return errors.New("simulated disk save failure")
				}
				return nil
			},
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		var wg sync.WaitGroup
		var failCode, okCode atomic.Int32

		// Start failing update first.
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doReq(t, http.MethodPut, ts.URL+"/api/providers", "cfg-race-tok", map[string]any{
				"model": "failing-model",
			})
			r.Body.Close()
			failCode.Store(int32(r.StatusCode))
		}()

		select {
		case <-failStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for failing OnConfigUpdate to start")
		}

		// Launch concurrent successful update while failing update is in flight.
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doReq(t, http.MethodPut, ts.URL+"/api/providers", "cfg-race-tok", map[string]any{
				"model": "committed-model",
			})
			r.Body.Close()
			okCode.Store(int32(r.StatusCode))
		}()

		// Give second request time to queue behind cfgUpdateMu, then let failing save return error.
		time.Sleep(30 * time.Millisecond)
		close(failRelease)
		wg.Wait()

		if failCode.Load() != http.StatusInternalServerError {
			t.Fatalf("failing PUT status = %d, want 500", failCode.Load())
		}
		if okCode.Load() != http.StatusOK {
			t.Fatalf("successful PUT status = %d, want 200", okCode.Load())
		}

		snap := srv.snapshotConfig()
		if snap.Provider.Model != "committed-model" {
			t.Fatalf("config model = %q after concurrent fail+success, want committed-model", snap.Provider.Model)
		}

		// Now run reverse order: committed-model succeeds, followed by another failing save -> MUST stay committed-model.
		rFail2 := doReq(t, http.MethodPut, ts.URL+"/api/providers", "cfg-race-tok", map[string]any{
			"model": "failing-model",
		})
		rFail2.Body.Close()
		if rFail2.StatusCode != http.StatusInternalServerError {
			t.Fatalf("second failing PUT status = %d, want 500", rFail2.StatusCode)
		}
		if got := srv.snapshotConfig().Provider.Model; got != "committed-model" {
			t.Fatalf("config model clobbered to %q, want committed-model", got)
		}
	})

	t.Run("failed_put_never_clobbers_external_concurrent_config_write", func(t *testing.T) {
		var cfgMu sync.RWMutex
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "cfg-ext-tok"
		cfg.Provider.Preset = "openrouter"
		cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
		cfg.Provider.Model = "initial-model"

		srv := New(Deps{
			Config:   cfg,
			ConfigMu: &cfgMu,
			OnConfigUpdate: func(_ *config.Config) error {
				// Simulate a concurrent direct config update succeeding while this HTTP save fails.
				cfgMu.Lock()
				cfg.Provider.Model = "external-winner"
				cfgMu.Unlock()
				return errors.New("http save failed after external commit")
			},
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		r := doReq(t, http.MethodPut, ts.URL+"/api/providers", "cfg-ext-tok", map[string]any{
			"model": "failed-http-model",
		})
		r.Body.Close()
		if r.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", r.StatusCode)
		}
		if got := srv.snapshotConfig().Provider.Model; got != "external-winner" {
			t.Fatalf("failed PUT clobbered external concurrent commit: got %q, want external-winner", got)
		}
	})
}

func TestOverviewExposesConfiguredLLMProviderAndModel(t *testing.T) {
	t.Run("configured preset and model", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "tok-overview-1"
		cfg.Provider.Preset = "opencode"
		cfg.Provider.Model = "deepseek-v4.1-flash-fast"

		srv := New(Deps{Config: cfg, Store: store.NewMemoryStore()})
		defer srv.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Header.Set("Authorization", "Bearer tok-overview-1")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/overview status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode overview JSON: %v", err)
		}
		if payload["llm_provider"] != "opencode" {
			t.Fatalf("llm_provider = %v, want opencode", payload["llm_provider"])
		}
		if payload["llm_model"] != "deepseek-v4.1-flash-fast" {
			t.Fatalf("llm_model = %v, want deepseek-v4.1-flash-fast", payload["llm_model"])
		}
	})

	t.Run("empty preset with custom base_url reports custom", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "tok-overview-2"
		cfg.Provider.Preset = ""
		cfg.Provider.BaseURL = "https://llm.example.internal/v1"
		cfg.Provider.Model = "my-custom-model"

		srv := New(Deps{Config: cfg, Store: store.NewMemoryStore()})
		defer srv.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Header.Set("Authorization", "Bearer tok-overview-2")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/overview status = %d, want 200", rr.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode overview JSON: %v", err)
		}
		if payload["llm_provider"] != "custom" {
			t.Fatalf("llm_provider = %v, want custom", payload["llm_provider"])
		}
		if payload["llm_model"] != "my-custom-model" {
			t.Fatalf("llm_model = %v, want my-custom-model", payload["llm_model"])
		}
	})

	t.Run("empty preset and base_url reports empty provider", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "tok-overview-3"
		cfg.Provider.Preset = ""
		cfg.Provider.BaseURL = ""
		cfg.Provider.Model = ""

		srv := New(Deps{Config: cfg, Store: store.NewMemoryStore()})
		defer srv.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Header.Set("Authorization", "Bearer tok-overview-3")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/overview status = %d, want 200", rr.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode overview JSON: %v", err)
		}
		if payload["llm_provider"] != "" || payload["llm_model"] != "" {
			t.Fatalf("expected empty llm_provider/llm_model, got %v / %v", payload["llm_provider"], payload["llm_model"])
		}
	})
}

func TestV051OverviewExposesUpdateStatus(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-ov-upd"
	srv := New(Deps{
		Config: cfg,
		Store:  store.NewMemoryStore(),
		UpdateStatusFn: func() (string, string, bool) {
			return "v0.5.0", "v0.5.1", true
		},
	})
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.Header.Set("Authorization", "Bearer tok-ov-upd")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status = %d", rr.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["version"] != "v0.5.0" || payload["latest_version"] != "v0.5.1" || payload["update_available"] != true {
		t.Fatalf("unexpected update status fields in /api/overview: %+v", payload)
	}
}

func TestHandleTestProviderIgnoresProxyAndDisablesRedirects(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"proxied","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer proxySrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"redirected","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer targetSrv.Close()

	redirectorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/v1/chat/completions", http.StatusFound)
	}))
	defer redirectorSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"direct","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer okSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-netguard-prov"
	srv := New(Deps{Config: cfg, AgentEngine: &fakeAgent{}})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Direct loopback test must bypass HTTP_PROXY / HTTPS_PROXY.
	okBody, _ := json.Marshal(map[string]string{
		"preset":   "custom",
		"base_url": okSrv.URL,
		"model":    "local-model",
	})
	resp := doReq(t, http.MethodPost, ts.URL+"/api/providers/test", "tok-netguard-prov", json.RawMessage(okBody))
	var okOut map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&okOut); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || okOut["ok"] != true {
		t.Fatalf("expected direct draft test ok=true, got code=%d out=%+v", resp.StatusCode, okOut)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("expected HTTP_PROXY to be ignored, got %d proxy hits", proxyHits.Load())
	}

	// 2. Redirect responses must NOT be followed.
	redirBody, _ := json.Marshal(map[string]string{
		"preset":   "custom",
		"base_url": redirectorSrv.URL,
		"model":    "local-model",
	})
	respRedir := doReq(t, http.MethodPost, ts.URL+"/api/providers/test", "tok-netguard-prov", json.RawMessage(redirBody))
	var redirOut map[string]any
	if err := json.NewDecoder(respRedir.Body).Decode(&redirOut); err != nil {
		t.Fatal(err)
	}
	respRedir.Body.Close()
	if respRedir.StatusCode != http.StatusOK || redirOut["ok"] != false {
		t.Fatalf("expected redirect to fail draft test, got code=%d out=%+v", respRedir.StatusCode, redirOut)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d hits, want 0", targetHits.Load())
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("expected HTTP_PROXY to remain unused, got %d proxy hits", proxyHits.Load())
	}
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}
