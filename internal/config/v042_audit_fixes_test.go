package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHigh10ConfigValidateProviderAlertBudgetCloudIDAndSSLPassword(t *testing.T) {
	// 1. Non-inference loopback port without preset MUST NOT default to $0 local pricing.
	dir := t.TempDir()
	proxyPath := filepath.Join(dir, "litellm-proxy.yaml")
	if err := os.WriteFile(proxyPath, []byte("provider:\n  base_url: http://127.0.0.1:4000/v1\n  model: claude-3.7-sonnet\n"), 0o600); err != nil {
		t.Fatalf("write litellm-proxy.yaml: %v", err)
	}
	loadedProxy, err := Load(proxyPath)
	if err != nil {
		t.Fatalf("Load(litellm-proxy): %v", err)
	}
	if loadedProxy.Provider.Preset != "custom" {
		t.Fatalf("non-inference loopback proxy preset = %q, want custom", loadedProxy.Provider.Preset)
	}
	if loadedProxy.Provider.InputCostPerM == 0 && loadedProxy.Provider.OutputCostPerM == 0 {
		t.Fatalf("non-inference loopback proxy should NOT default to $0 local pricing: %+v", loadedProxy.Provider)
	}

	// Custom preset on non-inference loopback port also must NOT zero out OpenRouter defaults.
	customProxyPath := filepath.Join(dir, "custom-litellm.yaml")
	if err := os.WriteFile(customProxyPath, []byte("provider:\n  preset: custom\n  base_url: http://127.0.0.1:4000/v1\n  model: gpt-4o\n"), 0o600); err != nil {
		t.Fatalf("write custom-litellm.yaml: %v", err)
	}
	loadedCustomProxy, err := Load(customProxyPath)
	if err != nil {
		t.Fatalf("Load(custom-litellm): %v", err)
	}
	if loadedCustomProxy.Provider.InputCostPerM == 0 && loadedCustomProxy.Provider.OutputCostPerM == 0 {
		t.Fatalf("custom preset on non-inference loopback port should NOT default to $0 pricing: %+v", loadedCustomProxy.Provider)
	}

	// 2. Validate() rejects invalid Provider URLs, AlertWebhookURL, NaN/Inf/negative budgets & costs, and invalid solo Cloud.InstanceID.
	badCases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"provider_http_non_loopback", func(c *Config) { c.Provider.BaseURL = "http://llm.example.com/v1" }},
		{"provider_userinfo", func(c *Config) { c.Provider.BaseURL = "https://user:pass@openrouter.ai/api/v1" }},
		{"provider_bad_scheme", func(c *Config) { c.Provider.BaseURL = "ftp://openrouter.ai/api/v1" }},
		{"tier2_http_non_loopback", func(c *Config) { c.Provider.Tier2BaseURL = "http://192.168.1.50:8000/v1" }},
		{"tier2_userinfo", func(c *Config) { c.Provider.Tier2BaseURL = "https://u:p@api.deepseek.com/v1" }},
		{"fallback_http_non_loopback", func(c *Config) { c.Provider.FallbackBaseURL = "http://api.deepseek.com/v1" }},
		{"fallback_userinfo", func(c *Config) { c.Provider.FallbackBaseURL = "https://u:p@api.deepseek.com/v1" }},
		{"alert_webhook_http_non_loopback", func(c *Config) { c.Alerting.AlertWebhookURL = "http://hooks.example.com/alert" }},
		{"alert_webhook_userinfo", func(c *Config) { c.Alerting.AlertWebhookURL = "https://user:pass@hooks.example.com/alert" }},
		{"budget_negative", func(c *Config) { c.Provider.DailyBudgetUSD = -1.0 }},
		{"budget_nan", func(c *Config) { c.Provider.DailyBudgetUSD = math.NaN() }},
		{"budget_inf", func(c *Config) { c.Provider.DailyBudgetUSD = math.Inf(1) }},
		{"input_cost_negative", func(c *Config) { c.Provider.InputCostPerM = -0.1 }},
		{"output_cost_nan", func(c *Config) { c.Provider.OutputCostPerM = math.NaN() }},
		{"cached_cost_inf", func(c *Config) { c.Provider.CachedInputCostPerM = math.Inf(-1) }},
		{"tier2_input_negative", func(c *Config) { c.Provider.Tier2InputCostPerM = -1 }},
		{"tier2_output_nan", func(c *Config) { c.Provider.Tier2OutputCostPerM = math.NaN() }},
		{"tier2_cached_inf", func(c *Config) { c.Provider.Tier2CachedInputCostPerM = math.Inf(1) }},
		{"solo_bad_hetzner_instance_id", func(c *Config) {
			c.Cloud.Provider = "hetzner"
			c.Cloud.InstanceID = "not-numeric"
		}},
		{"solo_bad_proxmox_instance_id", func(c *Config) {
			c.Cloud.Provider = "proxmox"
			c.Cloud.InstanceID = "../evil/qemu/100"
		}},
		{"solo_bad_webhook_instance_id", func(c *Config) {
			c.Cloud.Provider = "webhook"
			c.Cloud.InstanceID = "bad/../id"
		}},
	}
	for _, tc := range badCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s, got nil", tc.name)
			}
		})
	}

	// Valid solo Hetzner numeric ID & empty solo InstanceID (for Hub) must pass Validate().
	validHetzner := DefaultConfig()
	validHetzner.Cloud.Provider = "hetzner"
	validHetzner.Cloud.InstanceID = "123456"
	if err := validHetzner.Validate(); err != nil {
		t.Fatalf("valid solo hetzner failed Validate(): %v", err)
	}
	validHubEmptyID := DefaultConfig()
	validHubEmptyID.Cloud.Provider = "hetzner"
	validHubEmptyID.Cloud.InstanceID = ""
	if err := validHubEmptyID.Validate(); err != nil {
		t.Fatalf("hetzner with empty solo instance_id failed Validate(): %v", err)
	}

	// 3. sslpassword redaction & detection in URI, malformed URI, and libpq DSNs.
	sslDSNs := []struct {
		name   string
		dsn    string
		secret string
	}{
		{"uri_query", "postgres://vigil@db.example:5432/vigil?sslmode=require&sslpassword=key-secret-1", "key-secret-1"},
		{"uri_query_upper", "postgres://vigil@db.example:5432/vigil?SSLPASSWORD=KeySecret2&sslmode=verify-full", "KeySecret2"},
		{"uri_malformed_percent", "postgres://vigil@db.example:5432/vigil?sslpassword=bad%2pass&sslmode=require", "bad%2pass"},
		{"libpq_quoted", "host=db.example user=vigil sslpassword='my key pass' dbname=vigil", "my key pass"},
		{"libpq_unquoted", "host=db.example user=vigil sslpassword=plainsslpass dbname=vigil", "plainsslpass"},
	}
	for _, tc := range sslDSNs {
		t.Run("sslpassword_"+tc.name, func(t *testing.T) {
			redacted := (DatabaseConfig{DSN: tc.dsn}).RedactedDSN()
			if strings.Contains(redacted, tc.secret) {
				t.Fatalf("RedactedDSN leaked sslpassword %q in %q", tc.secret, redacted)
			}
			if !strings.Contains(redacted, "***") {
				t.Fatalf("RedactedDSN missing *** mask in %q", redacted)
			}
			if !dsnHasPassword(tc.dsn) {
				t.Fatalf("dsnHasPassword(%q) = false, want true", tc.dsn)
			}
			cfg := &Config{Database: DatabaseConfig{DSN: tc.dsn}}
			if !cfg.HasPlaintextSecrets() {
				t.Fatalf("HasPlaintextSecrets() = false for sslpassword DSN %q, want true", tc.dsn)
			}
		})
	}
}
