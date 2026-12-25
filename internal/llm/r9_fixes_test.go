package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

// TestTier2CrossOriginDoesNotInheritTier1APIKey verifies that Router.UpdateConfig
// only inherits cfg.APIKey for Tier2APIKey when t2Base matches strings.TrimSpace(cfg.BaseURL),
// never leaking Tier-1's secret bearer token to a foreign Tier-2 origin.
func TestTier2CrossOriginDoesNotInheritTier1APIKey(t *testing.T) {
	var t1Auth, t2Auth string
	t1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t1Auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-t1"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer t1Srv.Close()

	t2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t2Auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-t2"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer t2Srv.Close()

	// 1. Cross-origin Tier2BaseURL without Tier2APIKey MUST NOT inherit Tier-1 APIKey.
	rCross := NewRouter(config.ProviderConfig{
		Preset:       "custom",
		BaseURL:      t1Srv.URL,
		APIKey:       "sk-tier1-secret",
		Model:        "tier1-m",
		Tier2Enabled: true,
		Tier2BaseURL: t2Srv.URL,
		Tier2Model:   "tier2-m",
	}, nil)
	rCross.mu.RLock()
	crossKey := rCross.tier2.apiKey
	rCross.mu.RUnlock()
	if crossKey != "" {
		t.Fatalf("cross-origin Tier-2 inherited Tier-1 apiKey %q, want empty", crossKey)
	}
	if _, err := rCross.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true); err != nil {
		t.Fatalf("cross-origin Tier-2 Complete: %v", err)
	}
	if t2Auth != "" {
		t.Fatalf("cross-origin Tier-2 server received Authorization %q, want empty", t2Auth)
	}

	// 2. Cross-origin Tier2Preset (e.g. deepseek vs openrouter) without Tier2APIKey MUST NOT inherit Tier-1 APIKey.
	rPresetCross := NewRouter(config.ProviderConfig{
		Preset:       "openrouter",
		BaseURL:      "https://openrouter.ai/api/v1",
		APIKey:       "sk-or-secret",
		Model:        "deepseek/deepseek-v4.1-flash-1214",
		Tier2Enabled: true,
		Tier2Preset:  "deepseek",
		Tier2Model:   "deepseek-chat",
	}, nil)
	rPresetCross.mu.RLock()
	presetCrossKey := rPresetCross.tier2.apiKey
	rPresetCross.mu.RUnlock()
	if presetCrossKey != "" {
		t.Fatalf("cross-origin Tier2Preset=deepseek inherited Tier-1 apiKey %q, want empty", presetCrossKey)
	}

	// 3. Same-origin Tier-2 (omitted Tier2BaseURL or identical URL) DOES inherit Tier-1 APIKey.
	t1Auth = ""
	rSame := NewRouter(config.ProviderConfig{
		Preset:       "custom",
		BaseURL:      " " + t1Srv.URL + " ",
		APIKey:       "sk-shared-same-origin",
		Model:        "tier1-m",
		Tier2Enabled: true,
		Tier2Model:   "tier2-m",
	}, nil)
	if _, err := rSame.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true); err != nil {
		t.Fatalf("same-origin Tier-2 Complete: %v", err)
	}
	if t1Auth != "Bearer sk-shared-same-origin" {
		t.Fatalf("same-origin Tier-2 Authorization = %q, want Bearer sk-shared-same-origin", t1Auth)
	}

	// 4. Explicit Tier2APIKey on cross-origin Tier2BaseURL uses Tier2APIKey (never Tier-1's key).
	t2Auth = ""
	rExplicit := NewRouter(config.ProviderConfig{
		Preset:       "custom",
		BaseURL:      t1Srv.URL,
		APIKey:       "sk-tier1-secret",
		Model:        "tier1-m",
		Tier2Enabled: true,
		Tier2BaseURL: t2Srv.URL,
		Tier2APIKey:  "sk-tier2-explicit",
		Tier2Model:   "tier2-m",
	}, nil)
	if _, err := rExplicit.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true); err != nil {
		t.Fatalf("explicit Tier2APIKey Complete: %v", err)
	}
	if t2Auth != "Bearer sk-tier2-explicit" {
		t.Fatalf("explicit Tier-2 Authorization = %q, want Bearer sk-tier2-explicit", t2Auth)
	}
}

// TestPresetlessLoopbackYAMLRouterNoOpenRouterHeadersOrThinking verifies that loading
// a YAML with only a loopback provider.base_url (no explicit preset) yields Preset="local"
// and NewRouter sends neither OpenRouter headers nor thinking probe fields.
func TestPresetlessLoopbackYAMLRouterNoOpenRouterHeadersOrThinking(t *testing.T) {
	var gotReferer, gotTitle string
	var gotBody map[string]any
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReferer = r.Header.Get("HTTP-Referer")
		gotTitle = r.Header.Get("X-Title")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-local"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}`))
	}))
	defer localSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "local.yaml")
	yamlBody := "provider:\n  base_url: " + localSrv.URL + "/v1\n  model: qwen2.5:7b\n"
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	// Ephemeral loopback port (not Ollama/vLLM 11434/8000/1234/8080) must NOT default
	// to $0 local preset, while still clearing OpenRouter preset so no OpenRouter headers
	// or thinking probes are sent.
	if cfg.Provider.Preset != "custom" {
		t.Fatalf("cfg.Provider.Preset = %q, want custom", cfg.Provider.Preset)
	}

	router := NewRouter(cfg.Provider, nil)
	if _, err := router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
	}, "triage", false); err != nil {
		t.Fatalf("router.Complete: %v", err)
	}
	if gotReferer != "" || gotTitle != "" {
		t.Fatalf("local loopback server received OpenRouter headers referer=%q title=%q", gotReferer, gotTitle)
	}
	if _, hasThinking := gotBody["thinking"]; hasThinking {
		t.Fatalf("local loopback server received thinking probe field: %+v", gotBody)
	}
}

// TestClientDefaultEgressSafetyAndNoRedirects verifies that Client's default HTTP client
// disables HTTP redirects, blocks cloud IMDS/link-local/NAT64 addresses, and still allows
// loopback and RFC1918 private LAN addresses for self-hosted Ollama/vLLM.
func TestClientDefaultEgressSafetyAndNoRedirects(t *testing.T) {
	// 1. Unit-check blocked vs allowed IP classification.
	blockedIPs := []string{
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fe80::1%eth0",
		"192.0.0.192",
		"64:ff9b::169.254.169.254",
		"::ffff:169.254.169.254",
		"::ffff:192.0.0.192",
		"fd00:ec2::254",
		"100.100.100.200",
		"0.0.0.0",
		"::",
	}
	for _, raw := range blockedIPs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if _, blocked := isBlockedLLMEgressIP(addr); !blocked {
			t.Errorf("expected %s to be blocked by isBlockedLLMEgressIP", raw)
		}
	}

	allowedIPs := []string{
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"10.0.0.5",
		"172.16.1.10",
		"192.168.1.50",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowedIPs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if reason, blocked := isBlockedLLMEgressIP(addr); blocked {
			t.Errorf("expected %s to be allowed for self-hosted/public LLM, got blocked (%s)", raw, reason)
		}
	}

	// 2. Redirects MUST NOT be followed and MUST NOT leak Authorization to redirect target.
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirectClient := NewClient(ClientConfig{
		Provider:   "custom",
		BaseURL:    redirectSrv.URL,
		APIKey:     "sk-must-not-leak",
		Model:      "m",
		MaxRetries: 1,
	})
	_, err := redirectClient.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusFound {
		t.Fatalf("expected HTTP 302 error without following redirect, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d hits, want 0", targetHits.Load())
	}

	// 3. Direct DialContext SSRF block against IMDS fails fast with errEgressBlocked (zero retries).
	for _, imdsURL := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://192.0.0.192/opc/v2",
		"http://[fe80::1]/v1",
		"http://[64:ff9b::a9fe:a9fe]/v1",
	} {
		imdsClient := NewClient(ClientConfig{
			Provider:    "custom",
			BaseURL:     imdsURL,
			Model:       "m",
			MaxRetries:  3,
			BaseBackoff: 5 * time.Second,
			Timeout:     2 * time.Second,
		})
		start := time.Now()
		_, err := imdsClient.Chat(context.Background(), core.LLMRequest{
			Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
		})
		if !errors.Is(err, errEgressBlocked) {
			t.Fatalf("IMDS URL %s expected errEgressBlocked, got %v", imdsURL, err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("IMDS URL %s took %v (should fail fast without retries)", imdsURL, elapsed)
		}
	}

	// 4. Loopback self-hosted endpoint continues to work cleanly through default safe client.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"local-ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer okSrv.Close()

	okClient := NewClient(ClientConfig{
		Provider: "local",
		BaseURL:  okSrv.URL,
		Model:    "llama3",
	})
	resp, err := okClient.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil || resp.Content != "local-ok" {
		t.Fatalf("loopback Chat failed: resp=%+v err=%v", resp, err)
	}
}
