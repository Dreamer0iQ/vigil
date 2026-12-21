package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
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

func TestHandleCleanEndpoint(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-clean"
	cfg.NodeName = "hub-test"
	srv := New(Deps{
		Config:      cfg,
		AgentEngine: &fakeAgent{},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/clean", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer tok-clean")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var res map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if resp.StatusCode != http.StatusOK || res["ok"] != true {
		t.Fatalf("POST /api/clean failed: status=%d body=%+v", resp.StatusCode, res)
	}
	incMap, _ := res["incident"].(map[string]any)
	if incMap == nil || incMap["id"] != "inc-disk-1" || incMap["node_id"] != "hub-test" {
		t.Fatalf("unexpected /api/clean incident payload: %+v", res)
	}
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}
