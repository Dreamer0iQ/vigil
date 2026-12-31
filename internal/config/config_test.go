package config

import (
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/core"
)

func TestDefaultConfigAndPresets(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Role != core.RoleSolo {
		t.Fatalf("expected role solo, got %q", cfg.Role)
	}
	if cfg.DataDir != "/var/lib/vigil" {
		t.Fatalf("unexpected data_dir: %q", cfg.DataDir)
	}
	if cfg.Web.Listen != "127.0.0.1:9090" || cfg.Web.Theme != "dark" {
		t.Fatalf("unexpected web defaults: %+v", cfg.Web)
	}
	if cfg.Hub.Listen != "0.0.0.0:8443" || cfg.Hub.HeartbeatTimeoutSec != 60 {
		t.Fatalf("unexpected hub defaults: %+v", cfg.Hub)
	}
	if cfg.Security.AutoFreezeEnabled {
		t.Fatal("auto_freeze_enabled must default to false")
	}
	if cfg.Security.DeadmanMinutes != 5 || cfg.Security.TrustTTLDays != 30 {
		t.Fatalf("unexpected security defaults: %+v", cfg.Security)
	}
	if cfg.Intervals.SurvivalSec != 10 || cfg.Intervals.ExposureSec != 30 ||
		cfg.Intervals.ServicesSec != 30 || cfg.Intervals.IntrusionSec != 60 ||
		cfg.Intervals.VulnsHours != 6 || cfg.Intervals.DDOSec != 15 {
		t.Fatalf("unexpected interval defaults: %+v", cfg.Intervals)
	}
	if cfg.Provider.BaseURL != "https://openrouter.ai/api/v1" || cfg.Provider.Model != "deepseek/deepseek-v4.1-flash-1214" {
		t.Fatalf("unexpected openrouter preset: %+v", cfg.Provider)
	}
	if cfg.Provider.InputCostPerM != 0.15 || cfg.Provider.OutputCostPerM != 0.60 || cfg.Provider.CachedInputCostPerM != 0.003 {
		t.Fatalf("unexpected openrouter pricing: %+v", cfg.Provider)
	}
	if cfg.Database.Host != "127.0.0.1" || cfg.Database.Port != 5432 ||
		cfg.Database.User != "vigil" || cfg.Database.Name != "vigil" ||
		cfg.Database.EffectiveSSLMode() != "disable" || cfg.Database.MaxConns != 10 {
		t.Fatalf("unexpected database defaults: %+v", cfg.Database)
	}

	if err := cfg.ApplyPreset("deepseek"); err != nil {
		t.Fatalf("ApplyPreset deepseek failed: %v", err)
	}
	if cfg.Provider.BaseURL != "https://api.deepseek.com/v1" || cfg.Provider.Model != "deepseek-flash" {
		t.Fatalf("unexpected deepseek preset: %+v", cfg.Provider)
	}
	if cfg.Provider.InputCostPerM != 0.15 || cfg.Provider.OutputCostPerM != 0.60 || cfg.Provider.CachedInputCostPerM != 0.003 {
		t.Fatalf("unexpected deepseek pricing: %+v", cfg.Provider)
	}

	cfg.Provider.BaseURL = "https://custom.local/v1"
	cfg.Provider.Model = "my-model"
	if err := cfg.ApplyPreset("custom"); err != nil {
		t.Fatalf("ApplyPreset custom failed: %v", err)
	}
	if cfg.Provider.BaseURL != "https://custom.local/v1" || cfg.Provider.Model != "my-model" {
		t.Fatalf("custom preset should preserve URL/model: %+v", cfg.Provider)
	}

	if err := cfg.ApplyPreset("nonexistent"); err == nil {
		t.Fatal("expected error for unknown preset")
	}
}

func TestDatabaseDSNAndRedaction(t *testing.T) {
	// Constructed DSN with special characters in password and custom port/sslmode.
	db := DatabaseConfig{
		Host:     "db.internal",
		Port:     5433,
		User:     "vigil_user",
		Password: "p@ss:w/ord?1#2",
		Name:     "vigil_prod",
		SSLMode:  "require",
	}
	got := db.EffectiveDSN()
	want := "postgres://vigil_user:p%40ss%3Aw%2Ford%3F1%232@db.internal:5433/vigil_prod?sslmode=require"
	if got != want {
		t.Fatalf("EffectiveDSN() = %q, want %q", got, want)
	}
	redacted := db.RedactedDSN()
	wantRedacted := "postgres://vigil_user:***@db.internal:5433/vigil_prod?sslmode=require"
	if redacted != wantRedacted {
		t.Fatalf("RedactedDSN() = %q, want %q", redacted, wantRedacted)
	}

	// Explicit DSN overrides individual fields.
	db.DSN = "postgres://admin:supersecret@10.0.0.5:5432/customdb?sslmode=verify-full"
	if db.EffectiveDSN() != db.DSN {
		t.Fatalf("explicit DSN should win: got %q", db.EffectiveDSN())
	}
	if got := db.RedactedDSN(); got != "postgres://admin:***@10.0.0.5:5432/customdb?sslmode=verify-full" {
		t.Fatalf("RedactedDSN explicit = %q", got)
	}

	// Zero-value config uses safe defaults without password.
	var zero DatabaseConfig
	if got := zero.EffectiveDSN(); got != "postgres://vigil@127.0.0.1:5432/vigil?sslmode=disable" {
		t.Fatalf("zero EffectiveDSN() = %q", got)
	}
	if got := zero.RedactedDSN(); got != "postgres://vigil@127.0.0.1:5432/vigil?sslmode=disable" {
		t.Fatalf("zero RedactedDSN() = %q", got)
	}

	// IPv6 host handling.
	ipv6 := DatabaseConfig{Host: "::1", Port: 5432, User: "vigil", Name: "vigil"}
	if got := ipv6.EffectiveDSN(); got != "postgres://vigil@[::1]:5432/vigil?sslmode=disable" {
		t.Fatalf("IPv6 EffectiveDSN() = %q", got)
	}
}

func TestDatabaseSSLModeHostAwareDefaults(t *testing.T) {
	cases := []struct {
		name    string
		cfg     DatabaseConfig
		wantDSN string
	}{
		{
			name:    "loopback_127_defaults_disable",
			cfg:     DatabaseConfig{Host: "127.0.0.1", User: "vigil", Name: "vigil"},
			wantDSN: "postgres://vigil@127.0.0.1:5432/vigil?sslmode=disable",
		},
		{
			name:    "loopback_localhost_defaults_disable",
			cfg:     DatabaseConfig{Host: "localhost", User: "vigil", Name: "vigil"},
			wantDSN: "postgres://vigil@localhost:5432/vigil?sslmode=disable",
		},
		{
			name:    "loopback_ipv6_defaults_disable",
			cfg:     DatabaseConfig{Host: "::1", User: "vigil", Name: "vigil"},
			wantDSN: "postgres://vigil@[::1]:5432/vigil?sslmode=disable",
		},
		{
			name:    "remote_hostname_defaults_prefer",
			cfg:     DatabaseConfig{Host: "pg.prod.internal", User: "vigil", Name: "vigil"},
			wantDSN: "postgres://vigil@pg.prod.internal:5432/vigil?sslmode=prefer",
		},
		{
			name:    "remote_ip_defaults_prefer",
			cfg:     DatabaseConfig{Host: "10.0.0.5", User: "vigil", Name: "vigil"},
			wantDSN: "postgres://vigil@10.0.0.5:5432/vigil?sslmode=prefer",
		},
		{
			name:    "explicit_config_sslmode_overrides_remote_default",
			cfg:     DatabaseConfig{Host: "10.0.0.5", User: "vigil", Name: "vigil", SSLMode: "disable"},
			wantDSN: "postgres://vigil@10.0.0.5:5432/vigil?sslmode=disable",
		},
		{
			name:    "explicit_config_sslmode_overrides_loopback_default",
			cfg:     DatabaseConfig{Host: "localhost", User: "vigil", Name: "vigil", SSLMode: "require"},
			wantDSN: "postgres://vigil@localhost:5432/vigil?sslmode=require",
		},
		{
			name:    "remote_dsn_without_sslmode_defaults_prefer",
			cfg:     DatabaseConfig{DSN: "postgres://vigil:pw@db.example.com:5432/vigil"},
			wantDSN: "postgres://vigil:pw@db.example.com:5432/vigil?sslmode=prefer",
		},
		{
			name:    "loopback_dsn_without_sslmode_defaults_disable",
			cfg:     DatabaseConfig{DSN: "postgres://vigil:pw@localhost:5432/vigil"},
			wantDSN: "postgres://vigil:pw@localhost:5432/vigil?sslmode=disable",
		},
		{
			name:    "dsn_with_explicit_sslmode_is_honored_verbatim",
			cfg:     DatabaseConfig{DSN: "postgres://vigil:pw@db.example.com:5432/vigil?sslmode=verify-ca", SSLMode: "disable"},
			wantDSN: "postgres://vigil:pw@db.example.com:5432/vigil?sslmode=verify-ca",
		},
		{
			name:    "dsn_without_sslmode_honors_config_sslmode",
			cfg:     DatabaseConfig{DSN: "postgres://vigil:pw@db.example.com:5432/vigil", SSLMode: "require"},
			wantDSN: "postgres://vigil:pw@db.example.com:5432/vigil?sslmode=require",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.EffectiveDSN(); got != tc.wantDSN {
				t.Fatalf("EffectiveDSN() = %q, want %q", got, tc.wantDSN)
			}
		})
	}

	// Verify YAML load with remote host and omitted sslmode defaults to prefer (not disable).
	dir := t.TempDir()
	path := filepath.Join(dir, "remote-db.yaml")
	if err := os.WriteFile(path, []byte("database:\n  host: db.prod.example\n"), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := loaded.Database.EffectiveSSLMode(); got != "prefer" {
		t.Fatalf("loaded remote host EffectiveSSLMode() = %q, want prefer", got)
	}
	if got := loaded.Database.EffectiveDSN(); got != "postgres://vigil@db.prod.example:5432/vigil?sslmode=prefer" {
		t.Fatalf("loaded remote host EffectiveDSN() = %q", got)
	}
}

func TestSaveLoadAtomicAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "vigil.yaml")

	cfg := DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.NodeName = "hub-01"
	cfg.Provider.APIKey = "sk-test-123"
	cfg.Telegram.BotToken = "tg-test-456"
	cfg.Telegram.AllowedChatIDs = []int64{1001, 1002}
	cfg.Security.CanaryPaths = []string{"/etc/vigil-canary"}
	cfg.Cloud.WebhookHeaders = map[string]string{"X-Auth": "secret"}

	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", perm)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Role != core.RoleHub || loaded.NodeName != "hub-01" {
		t.Fatalf("roundtrip mismatch: %+v", loaded)
	}
	if loaded.Provider.APIKey != "sk-test-123" || loaded.Telegram.BotToken != "tg-test-456" {
		t.Fatalf("secret roundtrip mismatch")
	}
	if len(loaded.Telegram.AllowedChatIDs) != 2 || loaded.Cloud.WebhookHeaders["X-Auth"] != "secret" {
		t.Fatalf("nested field roundtrip mismatch: %+v", loaded)
	}
}

func TestEnvOverridesAndPresetResolutionOnLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vigil.yaml")
	raw := []byte("provider:\n  preset: deepseek\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write raw yaml: %v", err)
	}

	t.Setenv("VIGIL_API_KEY", "env-api-key")
	t.Setenv("VIGIL_TG_TOKEN", "env-tg-token")
	t.Setenv("VIGIL_WEB_TOKEN", "env-web-token")
	t.Setenv("VIGIL_CLOUD_TOKEN", "env-cloud-token")
	t.Setenv("DATABASE_URL", "postgres://fallback:pw@127.0.0.1:5432/fb?sslmode=disable")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Database.DSN != "postgres://fallback:pw@127.0.0.1:5432/fb?sslmode=disable" {
		t.Fatalf("DATABASE_URL not applied: %q", cfg.Database.DSN)
	}
	if cfg.Provider.BaseURL != "https://api.deepseek.com/v1" || cfg.Provider.Model != "deepseek-flash" {
		t.Fatalf("expected deepseek preset defaults on load, got %+v", cfg.Provider)
	}
	if cfg.Provider.APIKey != "env-api-key" ||
		cfg.Telegram.BotToken != "env-tg-token" ||
		cfg.Web.AuthToken != "env-web-token" ||
		cfg.Cloud.APIToken != "env-cloud-token" {
		t.Fatalf("env overrides not applied: api=%q tg=%q web=%q cloud=%q",
			cfg.Provider.APIKey, cfg.Telegram.BotToken, cfg.Web.AuthToken, cfg.Cloud.APIToken)
	}

	// VIGIL_DATABASE_URL takes precedence over DATABASE_URL.
	t.Setenv("VIGIL_DATABASE_URL", "postgres://primary:pw@10.0.0.1:5432/vigil?sslmode=require")
	cfg2, err := Load(path)
	if err != nil {
		t.Fatalf("Load with VIGIL_DATABASE_URL failed: %v", err)
	}
	if cfg2.Database.DSN != "postgres://primary:pw@10.0.0.1:5432/vigil?sslmode=require" {
		t.Fatalf("VIGIL_DATABASE_URL should override DATABASE_URL, got %q", cfg2.Database.DSN)
	}
}

func TestRedactedDSNQueryAndQuotedLibpq(t *testing.T) {
	cases := []struct {
		name      string
		dsn       string
		want      string
		forbidden []string
	}{
		{
			name:      "uri_query_password",
			dsn:       "postgres://vigil@127.0.0.1:5432/vigil?sslmode=require&password=topsecret",
			want:      "postgres://vigil@127.0.0.1:5432/vigil?password=***&sslmode=require",
			forbidden: []string{"topsecret"},
		},
		{
			name:      "uri_userinfo_and_query_password",
			dsn:       "postgres://vigil:pass1@db:5432/vigil?Password=pass2&sslmode=disable",
			want:      "postgres://vigil:***@db:5432/vigil?Password=***&sslmode=disable",
			forbidden: []string{"pass1", "pass2"},
		},
		{
			name:      "libpq_single_quoted_with_spaces_and_escape",
			dsn:       `host=127.0.0.1 port=5432 user=vigil password='a b \'secret\' c' dbname=vigil`,
			want:      `host=127.0.0.1 port=5432 user=vigil password=*** dbname=vigil`,
			forbidden: []string{"secret", "a b"},
		},
		{
			name:      "libpq_double_quoted_and_spaces_around_eq",
			dsn:       `host=db password = "s e c r e t" sslmode=require`,
			want:      `host=db password=*** sslmode=require`,
			forbidden: []string{"s e c r e t"},
		},
		{
			name:      "libpq_unquoted",
			dsn:       `host=127.0.0.1 password=plainpass dbname=vigil`,
			want:      `host=127.0.0.1 password=*** dbname=vigil`,
			forbidden: []string{"plainpass"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := (DatabaseConfig{DSN: tc.dsn}).RedactedDSN()
			if got != tc.want {
				t.Fatalf("RedactedDSN() = %q, want %q", got, tc.want)
			}
			for _, f := range tc.forbidden {
				if containsSubstr(got, f) {
					t.Fatalf("RedactedDSN() leaked %q in %q", f, got)
				}
			}
		})
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexString(s, sub) >= 0
}

func indexString(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestSaveOmitsEnvSourcedSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vigil.yaml")
	if err := os.WriteFile(path, []byte("node_name: node-1\n"), 0o600); err != nil {
		t.Fatalf("write seed yaml: %v", err)
	}

	t.Setenv("VIGIL_DATABASE_URL", "postgres://envuser:envdbpass@10.0.0.1:5432/vigil")
	t.Setenv("VIGIL_API_KEY", "env-secret-api-key")
	t.Setenv("VIGIL_TG_TOKEN", "env-secret-tg-token")
	t.Setenv("VIGIL_WEB_TOKEN", "env-secret-web-token")
	t.Setenv("VIGIL_CLOUD_TOKEN", "env-secret-cloud-token")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Mutate an unrelated field (e.g. TOFU hub pin) and persist.
	cfg.Hub.PinnedHubFP = "SHA256:deadbeef"
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	raw := string(rawBytes)
	for _, secret := range []string{
		"envdbpass",
		"env-secret-api-key",
		"env-secret-tg-token",
		"env-secret-web-token",
		"env-secret-cloud-token",
	} {
		if containsSubstr(raw, secret) {
			t.Fatalf("Save persisted env secret %q into config.yaml:\n%s", secret, raw)
		}
	}
	if !containsSubstr(raw, "SHA256:deadbeef") {
		t.Fatalf("expected non-secret update to be persisted:\n%s", raw)
	}

	// Explicit user override of APIKey (different from env value) SHOULD be persisted,
	// while untouched env secrets stay omitted.
	cfg.Provider.APIKey = "sk-explicit-ui-key"
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save explicit override: %v", err)
	}
	rawBytes, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile 2: %v", err)
	}
	raw = string(rawBytes)
	if !containsSubstr(raw, "sk-explicit-ui-key") {
		t.Fatalf("expected explicit APIKey override to be persisted:\n%s", raw)
	}
	if containsSubstr(raw, "env-secret-tg-token") || containsSubstr(raw, "envdbpass") {
		t.Fatalf("untouched env secrets must stay omitted:\n%s", raw)
	}
}

func TestNewConfigFieldsDefaultsAndEnvRedaction(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Database.RetentionMetricsDays != 14 ||
		cfg.Database.RetentionStepsDays != 30 ||
		cfg.Database.RetentionUsageDays != 90 ||
		cfg.Database.RetentionIncidentsDays != 90 {
		t.Fatalf("unexpected retention defaults: %+v", cfg.Database)
	}
	pol := cfg.Database.RetentionPolicy()
	if pol.MetricsDays != 14 || pol.AgentStepsDays != 30 || pol.LLMUsageDays != 90 || pol.ResolvedIncidentsDays != 90 {
		t.Fatalf("unexpected RetentionPolicy(): %+v", pol)
	}
	if cfg.Telegram.Lang != "en" {
		t.Fatalf("expected default telegram lang en, got %q", cfg.Telegram.Lang)
	}
	if !cfg.Hub.AutoTLS || cfg.Hub.AllowInsecureWS || cfg.Hub.HubTLSCertFP != "" || cfg.Hub.TLSCAFile != "" {
		t.Fatalf("expected hub AutoTLS=true, AllowInsecureWS=false, and empty TLS pin/CA by default: %+v", cfg.Hub)
	}
	if cfg.Web.TLSCertPath != "" || cfg.Web.TLSKeyPath != "" || cfg.Web.MetricsPublic {
		t.Fatalf("unexpected web TLS/metrics defaults: %+v", cfg.Web)
	}
	if cfg.Cloud.FirewallScopedOverride || cfg.Cloud.WebhookSecret != "" {
		t.Fatalf("unexpected cloud new field defaults: %+v", cfg.Cloud)
	}
	if cfg.Alerting.AlertWebhookURL != "" || cfg.Alerting.AlertWebhookSecret != "" {
		t.Fatalf("unexpected alerting defaults: %+v", cfg.Alerting)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "vigil.yaml")
	seed := `
database:
  retention_metrics_days: 7
  retention_steps_days: 15
  retention_usage_days: 45
  retention_incidents_days: 60
provider:
  preset: deepseek
  tier2_input_cost_per_m: 1.25
  tier2_output_cost_per_m: 5.0
  tier2_cached_input_cost_per_m: 0.25
  fallback_preset: openrouter
hub:
  auto_tls: false
  allow_insecure_ws: true
  hub_tls_cert_fp: SHA256:0123456789abcdef
  tls_ca_file: /etc/vigil/ca.pem
web:
  tls_cert_path: /etc/vigil/web.crt
  tls_key_path: /etc/vigil/web.key
  metrics_public: true
telegram:
  lang: ru
cloud:
  firewall_scoped_override: true
alerting:
  alert_webhook_url: https://hooks.example.com/alert
`
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatalf("write seed yaml: %v", err)
	}

	t.Setenv("VIGIL_FALLBACK_API_KEY", "env-fallback-secret")
	t.Setenv("VIGIL_WEBHOOK_SECRET", "env-cloud-webhook-secret")
	t.Setenv("VIGIL_ALERT_WEBHOOK_SECRET", "env-alert-webhook-secret")

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Database.RetentionMetricsDays != 7 || loaded.Database.RetentionStepsDays != 15 ||
		loaded.Database.RetentionUsageDays != 45 || loaded.Database.RetentionIncidentsDays != 60 {
		t.Fatalf("retention load mismatch: %+v", loaded.Database)
	}
	if loaded.Provider.Tier2InputCostPerM != 1.25 || loaded.Provider.Tier2OutputCostPerM != 5.0 ||
		loaded.Provider.Tier2CachedInputCostPerM != 0.25 {
		t.Fatalf("tier2 pricing mismatch: %+v", loaded.Provider)
	}
	if loaded.Provider.FallbackPreset != "openrouter" ||
		loaded.Provider.FallbackBaseURL != Presets["openrouter"].BaseURL ||
		loaded.Provider.FallbackModel != Presets["openrouter"].Model ||
		loaded.Provider.FallbackAPIKey != "env-fallback-secret" {
		t.Fatalf("fallback provider mismatch: %+v", loaded.Provider)
	}
	if loaded.Hub.AutoTLS || !loaded.Hub.AllowInsecureWS ||
		loaded.Hub.HubTLSCertFP != "SHA256:0123456789abcdef" ||
		loaded.Hub.TLSCAFile != "/etc/vigil/ca.pem" {
		t.Fatalf("hub flags mismatch: %+v", loaded.Hub)
	}
	if loaded.Web.TLSCertPath != "/etc/vigil/web.crt" || loaded.Web.TLSKeyPath != "/etc/vigil/web.key" || !loaded.Web.MetricsPublic {
		t.Fatalf("web TLS/metrics mismatch: %+v", loaded.Web)
	}
	if loaded.Telegram.Lang != "ru" {
		t.Fatalf("expected telegram lang ru, got %q", loaded.Telegram.Lang)
	}
	if !loaded.Cloud.FirewallScopedOverride || loaded.Cloud.WebhookSecret != "env-cloud-webhook-secret" {
		t.Fatalf("cloud new fields mismatch: %+v", loaded.Cloud)
	}
	if loaded.Alerting.AlertWebhookURL != "https://hooks.example.com/alert" ||
		loaded.Alerting.AlertWebhookSecret != "env-alert-webhook-secret" {
		t.Fatalf("alerting mismatch: %+v", loaded.Alerting)
	}

	// Saving must NOT persist env-sourced secrets.
	if err := loaded.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	raw := string(rawBytes)
	for _, secret := range []string{
		"env-fallback-secret",
		"env-cloud-webhook-secret",
		"env-alert-webhook-secret",
	} {
		if containsSubstr(raw, secret) {
			t.Fatalf("Save leaked env secret %q:\n%s", secret, raw)
		}
	}

	// VIGIL_LANG env override and invalid YAML lang fallback.
	t.Setenv("VIGIL_LANG", "en")
	loaded2, err := Load(path)
	if err != nil {
		t.Fatalf("Load 2: %v", err)
	}
	if loaded2.Telegram.Lang != "en" {
		t.Fatalf("expected VIGIL_LANG=en override, got %q", loaded2.Telegram.Lang)
	}

	// Invalid lang in YAML defaults safely to "en".
	badLangPath := filepath.Join(dir, "badlang.yaml")
	if err := os.WriteFile(badLangPath, []byte("telegram:\n  lang: fr\n"), 0o600); err != nil {
		t.Fatalf("write badlang yaml: %v", err)
	}
	t.Setenv("VIGIL_LANG", "")
	loaded3, err := Load(badLangPath)
	if err != nil {
		t.Fatalf("Load badlang: %v", err)
	}
	if loaded3.Telegram.Lang != "en" {
		t.Fatalf("expected invalid lang to normalize to en, got %q", loaded3.Telegram.Lang)
	}
}

func TestWebTrustedProxiesValidationAndRoundtrip(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig.Validate() failed: %v", err)
	}
	var nilCfg *Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("expected error validating nil Config")
	}

	valid := []string{"127.0.0.1", "10.0.0.5", "::1", "fd00::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8"}
	cfg.Web.TrustedProxies = valid
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid trusted_proxies failed Validate(): %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "trusted.yaml")
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save trusted_proxies: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load trusted_proxies: %v", err)
	}
	if len(loaded.Web.TrustedProxies) != len(valid) {
		t.Fatalf("loaded trusted_proxies len=%d, want %d: %+v", len(loaded.Web.TrustedProxies), len(valid), loaded.Web.TrustedProxies)
	}
	for i, want := range valid {
		if loaded.Web.TrustedProxies[i] != want {
			t.Errorf("trusted_proxies[%d] = %q, want %q", i, loaded.Web.TrustedProxies[i], want)
		}
	}

	invalidCases := []struct {
		name  string
		entry string
	}{
		{name: "empty", entry: ""},
		{name: "whitespace", entry: "   "},
		{name: "hostname", entry: "proxy.internal"},
		{name: "bad_ipv4_cidr", entry: "10.0.0.0/99"},
		{name: "bad_ipv6_cidr", entry: "2001:db8::/129"},
		{name: "ip_with_port", entry: "10.0.0.1:8080"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			c.Web.TrustedProxies = []string{"10.0.0.0/8", tc.entry}
			if err := c.Validate(); err == nil {
				t.Fatalf("expected Validate() error for trusted_proxies entry %q", tc.entry)
			}
			badPath := filepath.Join(dir, "bad-"+tc.name+".yaml")
			raw := "web:\n  trusted_proxies:\n    - \"" + tc.entry + "\"\n"
			if err := os.WriteFile(badPath, []byte(raw), 0o600); err != nil {
				t.Fatalf("write bad yaml: %v", err)
			}
			if _, err := Load(badPath); err == nil {
				t.Fatalf("expected Load() error for invalid trusted_proxies entry %q", tc.entry)
			}
		})
	}
}

func TestKeylessLocalPresetsAndCustomLoopbackPricing(t *testing.T) {
	wantPresets := map[string]string{
		"ollama":   "http://127.0.0.1:11434/v1",
		"vllm":     "http://127.0.0.1:8000/v1",
		"lmstudio": "http://127.0.0.1:1234/v1",
		"local":    "http://127.0.0.1:8080/v1",
	}

	dir := t.TempDir()
	for name, wantURL := range wantPresets {
		t.Run("preset_"+name, func(t *testing.T) {
			def, ok := Presets[name]
			if !ok {
				t.Fatalf("Presets missing %q", name)
			}
			if def.BaseURL != wantURL {
				t.Fatalf("Presets[%q].BaseURL = %q, want %q", name, def.BaseURL, wantURL)
			}
			if def.InputCostPerM != 0 || def.OutputCostPerM != 0 || def.CachedInputCostPerM != 0 {
				t.Fatalf("Presets[%q] expected $0 costs, got %+v", name, def)
			}

			// ApplyPreset over DefaultConfig must zero OpenRouter defaults.
			cfg := DefaultConfig()
			if err := cfg.ApplyPreset(name); err != nil {
				t.Fatalf("ApplyPreset(%q): %v", name, err)
			}
			if cfg.Provider.Preset != name || cfg.Provider.BaseURL != wantURL {
				t.Fatalf("ApplyPreset(%q) provider = %+v", name, cfg.Provider)
			}
			if cfg.Provider.InputCostPerM != 0 || cfg.Provider.OutputCostPerM != 0 || cfg.Provider.CachedInputCostPerM != 0 {
				t.Fatalf("ApplyPreset(%q) did not zero pricing: %+v", name, cfg.Provider)
			}

			// YAML Load with preset only must resolve loopback URL and $0 pricing (not OpenRouter defaults).
			p := filepath.Join(dir, name+".yaml")
			if err := os.WriteFile(p, []byte("provider:\n  preset: "+name+"\n"), 0o600); err != nil {
				t.Fatalf("write yaml: %v", err)
			}
			loaded, err := Load(p)
			if err != nil {
				t.Fatalf("Load(%q): %v", name, err)
			}
			if loaded.Provider.BaseURL != wantURL {
				t.Fatalf("Load(%q) BaseURL = %q, want %q", name, loaded.Provider.BaseURL, wantURL)
			}
			if loaded.Provider.InputCostPerM != 0 || loaded.Provider.OutputCostPerM != 0 || loaded.Provider.CachedInputCostPerM != 0 {
				t.Fatalf("Load(%q) inherited non-zero pricing: %+v", name, loaded.Provider)
			}
		})
	}

	// Custom preset with loopback URL and omitted costs defaults to $0 on Load and ApplyPreset.
	loopbackURLs := []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8000/v1",
		"http://[::1]:1234/v1",
	}
	for i, rawURL := range loopbackURLs {
		p := filepath.Join(dir, "custom-loopback-"+string(rune('a'+i))+".yaml")
		yamlBody := "provider:\n  preset: custom\n  base_url: " + rawURL + "\n  model: llama3.1\n"
		if err := os.WriteFile(p, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write custom loopback yaml: %v", err)
		}
		loaded, err := Load(p)
		if err != nil {
			t.Fatalf("Load custom loopback %s: %v", rawURL, err)
		}
		if loaded.Provider.InputCostPerM != 0 || loaded.Provider.OutputCostPerM != 0 || loaded.Provider.CachedInputCostPerM != 0 {
			t.Fatalf("Load custom loopback %s should default to $0 pricing, got %+v", rawURL, loaded.Provider)
		}

		cfg := DefaultConfig()
		cfg.Provider.BaseURL = rawURL
		if err := cfg.ApplyPreset("custom"); err != nil {
			t.Fatalf("ApplyPreset custom loopback %s: %v", rawURL, err)
		}
		if cfg.Provider.InputCostPerM != 0 || cfg.Provider.OutputCostPerM != 0 || cfg.Provider.CachedInputCostPerM != 0 {
			t.Fatalf("ApplyPreset custom loopback %s should zero OpenRouter defaults, got %+v", rawURL, cfg.Provider)
		}
	}

	// Explicit non-zero costs on custom loopback URL MUST be honored.
	pExplicit := filepath.Join(dir, "custom-loopback-explicit-cost.yaml")
	if err := os.WriteFile(pExplicit, []byte("provider:\n  preset: custom\n  base_url: http://127.0.0.1:11434/v1\n  model: llama3.1\n  input_cost_per_m: 0.42\n  output_cost_per_m: 1.25\n"), 0o600); err != nil {
		t.Fatalf("write explicit cost yaml: %v", err)
	}
	loadedExplicit, err := Load(pExplicit)
	if err != nil {
		t.Fatalf("Load explicit cost: %v", err)
	}
	if loadedExplicit.Provider.InputCostPerM != 0.42 || loadedExplicit.Provider.OutputCostPerM != 1.25 || loadedExplicit.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("explicit non-zero costs on custom loopback should be preserved, got %+v", loadedExplicit.Provider)
	}

	// Custom preset with a remote URL clears inherited OpenRouter flash pricing when costs are omitted
	// so llm.Router maps custom+{0,0,0} to model-aware non-zero pricing via defaultPricingForModel.
	pRemote := filepath.Join(dir, "custom-remote.yaml")
	if err := os.WriteFile(pRemote, []byte("provider:\n  preset: custom\n  base_url: https://llm.example.com/v1\n  model: prod-model\n"), 0o600); err != nil {
		t.Fatalf("write remote custom yaml: %v", err)
	}
	loadedRemote, err := Load(pRemote)
	if err != nil {
		t.Fatalf("Load remote custom: %v", err)
	}
	if loadedRemote.Provider.Preset != "custom" {
		t.Fatalf("remote custom URL Preset = %q, want custom", loadedRemote.Provider.Preset)
	}
	if loadedRemote.Provider.InputCostPerM != 0 || loadedRemote.Provider.OutputCostPerM != 0 || loadedRemote.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("remote custom URL should clear OpenRouter default pricing to 0 so router applies defaultPricingForModel, got %+v", loadedRemote.Provider)
	}
}

func TestHubNodeCloudBindingsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hub.yaml")

	seed := `role: hub
node_name: hub-1
hub:
  listen: 0.0.0.0:8443
  node_cloud_bindings:
    edge-1:
      provider: hetzner
      instance_id: "12345"
    edge-2:
      provider: proxmox
      instance_id: pve1/qemu/101
`
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatalf("write hub.yaml: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded.Hub.NodeCloudBindings) != 2 {
		t.Fatalf("expected 2 node_cloud_bindings, got %+v", loaded.Hub.NodeCloudBindings)
	}
	if got := loaded.Hub.NodeCloudBindings["edge-1"]; got.Provider != "hetzner" || got.InstanceID != "12345" {
		t.Fatalf("edge-1 binding mismatch: %+v", got)
	}
	if got := loaded.Hub.NodeCloudBindings["edge-2"]; got.Provider != "proxmox" || got.InstanceID != "pve1/qemu/101" {
		t.Fatalf("edge-2 binding mismatch: %+v", got)
	}

	outPath := filepath.Join(dir, "saved.yaml")
	if err := loaded.Save(outPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := Load(outPath)
	if err != nil {
		t.Fatalf("reload Save: %v", err)
	}
	if got := reloaded.Hub.NodeCloudBindings["edge-1"]; got.Provider != "hetzner" || got.InstanceID != "12345" {
		t.Fatalf("reloaded edge-1 binding mismatch: %+v", got)
	}
	if got := reloaded.Hub.NodeCloudBindings["edge-2"]; got.Provider != "proxmox" || got.InstanceID != "pve1/qemu/101" {
		t.Fatalf("reloaded edge-2 binding mismatch: %+v", got)
	}
}

func TestLoopbackBaseURLWithoutPresetDefaultsToZeroAndTier2Preset(t *testing.T) {
	dir := t.TempDir()

	// 1. Loopback provider.base_url without an explicit provider.preset MUST set Preset="custom"
	//    (never auto-rewritten to "local", which would falsely bill a paid loopback proxy at $0)
	//    and clear OpenRouter flash prices so llm.Router resolves defaultPricingForModel(cfg.Model).
	for i, rawURL := range []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8000/v1",
		"http://[::1]:1234/v1",
		"http://127.0.0.1:8080/v1",
	} {
		p := filepath.Join(dir, "loopback-nopreset-"+string(rune('a'+i))+".yaml")
		body := "provider:\n  base_url: " + rawURL + "\n  model: qwen2.5:7b\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write yaml: %v", err)
		}
		loaded, err := Load(p)
		if err != nil {
			t.Fatalf("Load(%s): %v", rawURL, err)
		}
		if loaded.Provider.Preset != "custom" {
			t.Fatalf("loopback %s without preset should set Preset=\"custom\", got %q", rawURL, loaded.Provider.Preset)
		}
		if loaded.Provider.InputCostPerM != 0 || loaded.Provider.OutputCostPerM != 0 || loaded.Provider.CachedInputCostPerM != 0 {
			t.Fatalf("loopback %s without preset should clear OpenRouter flash pricing, got %+v", rawURL, loaded.Provider)
		}
	}

	// Explicit non-zero pricing on loopback base_url without preset must still be honored
	// while setting Preset="custom" (never "local").
	pExplicit := filepath.Join(dir, "loopback-nopreset-explicit.yaml")
	if err := os.WriteFile(pExplicit, []byte("provider:\n  base_url: http://127.0.0.1:11434/v1\n  model: billed\n  input_cost_per_m: 0.5\n  output_cost_per_m: 1.5\n"), 0o600); err != nil {
		t.Fatalf("write explicit yaml: %v", err)
	}
	loadedExplicit, err := Load(pExplicit)
	if err != nil {
		t.Fatalf("Load explicit: %v", err)
	}
	if loadedExplicit.Provider.Preset != "custom" {
		t.Fatalf("preset-less loopback with explicit costs should set Preset=\"custom\", got %q", loadedExplicit.Provider.Preset)
	}
	if loadedExplicit.Provider.InputCostPerM != 0.5 || loadedExplicit.Provider.OutputCostPerM != 1.5 || loadedExplicit.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("explicit costs on preset-less loopback should be preserved, got %+v", loadedExplicit.Provider)
	}

	// Remote base_url without preset sets Preset="custom" and clears OpenRouter flash pricing
	// so llm.Router resolves non-zero defaultPricingForModel(cfg.Model).
	pRemote := filepath.Join(dir, "remote-nopreset.yaml")
	if err := os.WriteFile(pRemote, []byte("provider:\n  base_url: https://api.example.com/v1\n  model: remote-m\n"), 0o600); err != nil {
		t.Fatalf("write remote yaml: %v", err)
	}
	loadedRemote, err := Load(pRemote)
	if err != nil {
		t.Fatalf("Load remote: %v", err)
	}
	if loadedRemote.Provider.Preset != "custom" {
		t.Fatalf("remote base_url without preset Preset = %q, want custom", loadedRemote.Provider.Preset)
	}
	if loadedRemote.Provider.InputCostPerM != 0 || loadedRemote.Provider.OutputCostPerM != 0 || loadedRemote.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("remote base_url without preset should clear OpenRouter flash pricing, got %+v", loadedRemote.Provider)
	}

	// 2. Tier2Preset resolves defaults and round-trips via Save/Load.
	pT2 := filepath.Join(dir, "tier2-preset.yaml")
	t2YAML := "provider:\n  preset: openrouter\n  tier2_enabled: true\n  tier2_preset: ollama\n"
	if err := os.WriteFile(pT2, []byte(t2YAML), 0o600); err != nil {
		t.Fatalf("write tier2 preset yaml: %v", err)
	}
	loadedT2, err := Load(pT2)
	if err != nil {
		t.Fatalf("Load tier2 preset: %v", err)
	}
	if loadedT2.Provider.Tier2Preset != "ollama" ||
		loadedT2.Provider.Tier2BaseURL != Presets["ollama"].BaseURL ||
		loadedT2.Provider.Tier2Model != Presets["ollama"].Model {
		t.Fatalf("unexpected Tier2Preset resolution: %+v", loadedT2.Provider)
	}

	savedPath := filepath.Join(dir, "tier2-preset-saved.yaml")
	if err := loadedT2.Save(savedPath); err != nil {
		t.Fatalf("Save tier2 preset: %v", err)
	}
	reloadedT2, err := Load(savedPath)
	if err != nil {
		t.Fatalf("reload tier2 preset: %v", err)
	}
	if reloadedT2.Provider.Tier2Preset != "ollama" {
		t.Fatalf("reloaded Tier2Preset = %q, want ollama", reloadedT2.Provider.Tier2Preset)
	}
}

func TestNonLoopbackBaseURLWithoutPresetDefaultsToCustom(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name       string
		yaml       string
		wantPreset string
	}{
		{
			name:       "lan_vllm_no_preset",
			yaml:       "provider:\n  base_url: https://192.168.1.50:8000/v1\n  model: qwen2.5-32b\n",
			wantPreset: "custom",
		},
		{
			name:       "remote_custom_openai_compat_no_preset",
			yaml:       "provider:\n  base_url: https://vllm.internal.example/v1\n  model: llama-3.3-70b\n",
			wantPreset: "custom",
		},
		{
			name:       "openrouter_url_no_preset_keeps_openrouter",
			yaml:       "provider:\n  base_url: https://openrouter.ai/api/v1\n  model: deepseek/deepseek-v4.1-flash-1214\n",
			wantPreset: "openrouter",
		},
		{
			name:       "openrouter_uppercase_url_no_preset_keeps_openrouter",
			yaml:       "provider:\n  base_url: https://OPENROUTER.AI/api/v1\n  model: deepseek/deepseek-v4.1-flash-1214\n",
			wantPreset: "openrouter",
		},
		{
			name:       "loopback_8000_no_preset_becomes_custom",
			yaml:       "provider:\n  base_url: http://127.0.0.1:8000/v1\n  model: local-model\n",
			wantPreset: "custom",
		},
		{
			name:       "loopback_8080_no_preset_becomes_custom",
			yaml:       "provider:\n  base_url: http://127.0.0.1:8080/v1\n  model: claude-3.7-sonnet\n",
			wantPreset: "custom",
		},
		{
			name:       "explicit_ollama_preset_stays_ollama",
			yaml:       "provider:\n  preset: ollama\n  base_url: http://127.0.0.1:11434/v1\n  model: qwen2.5:7b\n",
			wantPreset: "ollama",
		},
		{
			name:       "explicit_preset_untouched",
			yaml:       "provider:\n  preset: openrouter\n  base_url: https://proxy.example.com/v1\n  model: custom-model\n",
			wantPreset: "openrouter",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write yaml: %v", err)
			}
			loaded, err := Load(p)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if loaded.Provider.Preset != tc.wantPreset {
				t.Fatalf("Preset = %q, want %q (provider=%+v)", loaded.Provider.Preset, tc.wantPreset, loaded.Provider)
			}
		})
	}
}

func TestDatabaseDriverPathTargetAndMaxConns(t *testing.T) {
	// Default solo config -> sqlite under DataDir/vigil.db, max_conns=10.
	solo := DefaultConfig()
	if got := solo.EffectiveDBDriver(); got != "sqlite" {
		t.Fatalf("solo default EffectiveDBDriver() = %q, want sqlite", got)
	}
	if got := solo.EffectiveDBPath(); got != "/var/lib/vigil/vigil.db" {
		t.Fatalf("solo default EffectiveDBPath() = %q, want /var/lib/vigil/vigil.db", got)
	}
	if got := solo.EffectiveDBTarget(); got != "sqlite:/var/lib/vigil/vigil.db" {
		t.Fatalf("solo EffectiveDBTarget() = %q", got)
	}
	if got := solo.DisplayDBTarget(); got != "/var/lib/vigil/vigil.db" {
		t.Fatalf("solo DisplayDBTarget() = %q", got)
	}
	if got := solo.EffectiveDBMaxConns(); got != 10 {
		t.Fatalf("solo EffectiveDBMaxConns() = %d, want 10", got)
	}

	// Custom DataDir and explicit Database.Path.
	solo.DataDir = "/srv/vigil-data"
	if got := solo.EffectiveDBPath(); got != "/srv/vigil-data/vigil.db" {
		t.Fatalf("custom DataDir EffectiveDBPath() = %q", got)
	}
	solo.Database.Path = "/mnt/fast/custom.db"
	if got := solo.EffectiveDBPath(); got != "/mnt/fast/custom.db" {
		t.Fatalf("explicit Path EffectiveDBPath() = %q", got)
	}
	if got := solo.EffectiveDBTarget(); got != "sqlite:/mnt/fast/custom.db" {
		t.Fatalf("explicit Path EffectiveDBTarget() = %q", got)
	}

	// Hub role defaults to postgres and EffectiveDBMaxConns=25 when unset/default 10.
	hubCfg := DefaultConfig()
	hubCfg.Role = core.RoleHub
	if got := hubCfg.EffectiveDBDriver(); got != "postgres" {
		t.Fatalf("hub default EffectiveDBDriver() = %q, want postgres", got)
	}
	if got := hubCfg.EffectiveDBMaxConns(); got != 25 {
		t.Fatalf("hub default EffectiveDBMaxConns() = %d, want 25", got)
	}
	hubCfg.Database.MaxConns = 0
	if got := hubCfg.EffectiveDBMaxConns(); got != 25 {
		t.Fatalf("hub zero EffectiveDBMaxConns() = %d, want 25", got)
	}
	hubCfg.Database.MaxConns = 50
	if got := hubCfg.EffectiveDBMaxConns(); got != 50 {
		t.Fatalf("hub custom EffectiveDBMaxConns() = %d, want 50", got)
	}
	hubCfg.Database.MaxConns = 6
	if got := hubCfg.EffectiveDBMaxConns(); got != 6 {
		t.Fatalf("hub small custom EffectiveDBMaxConns() = %d, want 6", got)
	}

	// Hub + explicit sqlite is allowed.
	hubSQLite := DefaultConfig()
	hubSQLite.Role = core.RoleHub
	hubSQLite.Database.Driver = "sqlite3"
	if err := hubSQLite.Validate(); err != nil {
		t.Fatalf("hub + sqlite3 should validate cleanly: %v", err)
	}
	if got := hubSQLite.EffectiveDBDriver(); got != "sqlite" {
		t.Fatalf("sqlite3 should normalize to sqlite, got %q", got)
	}

	// Node role defaults to "" (DB-free).
	nodeCfg := DefaultConfig()
	nodeCfg.Role = core.RoleNode
	if got := nodeCfg.EffectiveDBDriver(); got != "" {
		t.Fatalf("node EffectiveDBDriver() = %q, want empty", got)
	}
	if got := nodeCfg.EffectiveDBTarget(); got != "" || nodeCfg.DisplayDBTarget() != "" {
		t.Fatalf("node targets should be empty, got target=%q display=%q", got, nodeCfg.DisplayDBTarget())
	}

	// Explicit PG config on solo preserves PostgreSQL seamlessly.
	pgCases := []struct {
		name   string
		mutate func(*DatabaseConfig)
	}{
		{"dsn", func(d *DatabaseConfig) { d.DSN = "postgres://vigil:pw@127.0.0.1:5432/vigil" }},
		{"password", func(d *DatabaseConfig) { d.Password = "secret" }},
		{"sslmode", func(d *DatabaseConfig) { d.SSLMode = "require" }},
		{"host", func(d *DatabaseConfig) { d.Host = "db.internal" }},
		{"port", func(d *DatabaseConfig) { d.Port = 5433 }},
		{"user", func(d *DatabaseConfig) { d.User = "customuser" }},
		{"name", func(d *DatabaseConfig) { d.Name = "customdb" }},
	}
	for _, tc := range pgCases {
		t.Run("solo_explicit_pg_"+tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.mutate(&c.Database)
			if got := c.EffectiveDBDriver(); got != "postgres" {
				t.Fatalf("EffectiveDBDriver() = %q, want postgres", got)
			}
			if got := c.DisplayDBTarget(); containsSubstr(got, "secret") || containsSubstr(got, ":pw@") {
				t.Fatalf("DisplayDBTarget() leaked secret: %q", got)
			}
		})
	}

	// Explicit driver aliases normalize cleanly; invalid drivers fail Validate().
	for raw, want := range map[string]string{
		"sqlite":     "sqlite",
		"SQLITE3":    "sqlite",
		"postgres":   "postgres",
		"PostgreSQL": "postgres",
		"pg":         "postgres",
	} {
		c := DefaultConfig()
		c.Database.Driver = raw
		if err := c.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", raw, err)
		}
		if got := c.EffectiveDBDriver(); got != want {
			t.Fatalf("EffectiveDBDriver(%q) = %q, want %q", raw, got, want)
		}
	}

	badDriver := DefaultConfig()
	badDriver.Database.Driver = "mysql"
	if err := badDriver.Validate(); err == nil {
		t.Fatal("expected Validate() error for unsupported database.driver")
	}
}

func TestWave0EnvOverridesAndSanitizedSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vigil.yaml")
	if err := os.WriteFile(path, []byte("role: solo\nnode_name: test-box\n"), 0o600); err != nil {
		t.Fatalf("write seed yaml: %v", err)
	}

	t.Setenv("VIGIL_ROLE", "hub")
	t.Setenv("VIGIL_DB_DRIVER", "sqlite")
	t.Setenv("VIGIL_DB_PATH", "/tmp/env-vigil.db")
	t.Setenv("VIGIL_DB_PASSWORD", "env-db-pass-secret")
	t.Setenv("VIGIL_TIER2_API_KEY", "env-tier2-api-secret")
	t.Setenv("VIGIL_WEB_LISTEN", "0.0.0.0:9090")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Role != core.RoleHub {
		t.Fatalf("VIGIL_ROLE not applied: %q", cfg.Role)
	}
	if cfg.Database.Driver != "sqlite" || cfg.Database.Path != "/tmp/env-vigil.db" || cfg.Database.Password != "env-db-pass-secret" {
		t.Fatalf("DB env overrides not applied: %+v", cfg.Database)
	}
	if cfg.Provider.Tier2APIKey != "env-tier2-api-secret" {
		t.Fatalf("VIGIL_TIER2_API_KEY not applied: %q", cfg.Provider.Tier2APIKey)
	}
	if cfg.Web.Listen != "0.0.0.0:9090" {
		t.Fatalf("VIGIL_WEB_LISTEN not applied: %q", cfg.Web.Listen)
	}

	// Saving must NOT persist env-sourced overrides or secrets into config.yaml.
	cfg.NodeName = "updated-box"
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	raw := string(rawBytes)
	for _, forbidden := range []string{
		"env-db-pass-secret",
		"env-tier2-api-secret",
		"/tmp/env-vigil.db",
		"0.0.0.0:9090",
		"role: hub",
	} {
		if containsSubstr(raw, forbidden) {
			t.Fatalf("Save persisted env override %q into YAML:\n%s", forbidden, raw)
		}
	}
	if !containsSubstr(raw, "updated-box") {
		t.Fatalf("Save dropped non-env mutation:\n%s", raw)
	}

	// Invalid VIGIL_ROLE fails closed on Load().
	t.Setenv("VIGIL_ROLE", "invalid-role")
	if _, err := Load(path); err == nil {
		t.Fatal("expected Load() error for invalid VIGIL_ROLE")
	}
}

func TestRedactedDSNUnparseableURIFallback(t *testing.T) {
	cases := []struct {
		name      string
		dsn       string
		want      string
		forbidden []string
	}{
		{
			name:      "unescaped_percent_in_password",
			dsn:       "postgres://admin:p%ssword@db.internal:5432/vigil?sslmode=require",
			want:      "postgres://admin:***@db.internal:5432/vigil?sslmode=require",
			forbidden: []string{"p%ssword"},
		},
		{
			name:      "unescaped_percent_and_at_and_query_password",
			dsn:       "postgresql://admin:p@ss%word@db.internal:5432/vigil?password=q%secret&sslmode=require",
			want:      "postgresql://admin:***@db.internal:5432/vigil?password=***&sslmode=require",
			forbidden: []string{"p@ss%word", "q%secret"},
		},
		{
			name:      "password_with_spaces_and_percent",
			dsn:       "POSTGRES://vigil:my pass%1@10.0.0.2:5432/vigil",
			want:      "POSTGRES://vigil:***@10.0.0.2:5432/vigil",
			forbidden: []string{"my pass%1"},
		},
		{
			name:      "query_only_password_on_malformed_uri",
			dsn:       "postgres://vigil@db.internal:5432/vigil?password=bad%2pass&sslmode=require",
			want:      "postgres://vigil@db.internal:5432/vigil?password=***&sslmode=require",
			forbidden: []string{"bad%2pass"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := (DatabaseConfig{DSN: tc.dsn}).RedactedDSN()
			if got != tc.want {
				t.Fatalf("RedactedDSN() = %q, want %q", got, tc.want)
			}
			for _, f := range tc.forbidden {
				if containsSubstr(got, f) {
					t.Fatalf("RedactedDSN() leaked %q in %q", f, got)
				}
			}
		})
	}
}

func TestCloudConfigHardeningAndInstanceIDValidation(t *testing.T) {
	validIDs := []struct {
		provider string
		id       string
	}{
		{"hetzner", "123456"},
		{"hetzner", "1"},
		{"proxmox", "pve1/qemu/101"},
		{"proxmox", "pve-node.01/lxc/200"},
		{"webhook", "node-eu-1"},
		{"webhook", "tenant:vm/42@prod"},
	}
	for _, tc := range validIDs {
		if err := ValidateCloudInstanceID(tc.provider, tc.id); err != nil {
			t.Errorf("ValidateCloudInstanceID(%q, %q) unexpected error: %v", tc.provider, tc.id, err)
		}
	}

	invalidIDs := []struct {
		provider string
		id       string
	}{
		{"hetzner", ""},
		{"hetzner", "0"},
		{"hetzner", "-42"},
		{"hetzner", "abc"},
		{"hetzner", "123/456"},
		{"proxmox", "101"},
		{"proxmox", "pve1/101"},
		{"proxmox", "pve1/kvm/101"},
		{"proxmox", "pve1/qemu/0"},
		{"proxmox", "pve1/qemu/abc"},
		{"proxmox", "../qemu/101"},
		{"proxmox", "/pve1/qemu/101"},
		{"webhook", ""},
		{"webhook", "has space"},
		{"webhook", "bad/../id"},
		{"webhook", "bad?query=1"},
		{"aws", "i-12345"},
		{"", "12345"},
	}
	for _, tc := range invalidIDs {
		if err := ValidateCloudInstanceID(tc.provider, tc.id); err == nil {
			t.Errorf("ValidateCloudInstanceID(%q, %q) expected error, got nil", tc.provider, tc.id)
		}
	}

	// Valid hardened CloudConfig round-trip + Validate().
	validFP := "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg := DefaultConfig()
	cfg.Cloud = CloudConfig{
		Provider:       "proxmox",
		Endpoint:       "https://pve.internal.example:8006",
		InstanceID:     "pve1/qemu/101",
		WebhookURL:     "https://hooks.example.com/kill?wait=true",
		TLSCAFile:      "/etc/pve/pve-root-ca.pem",
		TLSCertFP:      validFP,
		HTTPTimeoutSec: 60,
	}
	cfg.Telegram.AllowedUserIDs = []int64{42001, 42002}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid CloudConfig failed Validate(): %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "cloud.yaml")
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Cloud.TLSCAFile != "/etc/pve/pve-root-ca.pem" ||
		loaded.Cloud.TLSCertFP != validFP ||
		loaded.Cloud.HTTPTimeoutSec != 60 {
		t.Fatalf("CloudConfig new fields round-trip mismatch: %+v", loaded.Cloud)
	}
	if len(loaded.Telegram.AllowedUserIDs) != 2 || loaded.Telegram.AllowedUserIDs[0] != 42001 {
		t.Fatalf("Telegram.AllowedUserIDs round-trip mismatch: %+v", loaded.Telegram.AllowedUserIDs)
	}

	// Loopback HTTP endpoints/webhooks are permitted (for local proxies/tests).
	loopbackCfg := DefaultConfig()
	loopbackCfg.Cloud.Endpoint = "http://127.0.0.1:8006"
	loopbackCfg.Cloud.WebhookURL = "http://localhost:9000/hook?k=1"
	if err := loopbackCfg.Validate(); err != nil {
		t.Fatalf("loopback HTTP CloudConfig should validate: %v", err)
	}

	// Colon-separated raw 64-hex SHA-256 fingerprint is accepted.
	colonFP := DefaultConfig()
	colonFP.Cloud.TLSCertFP = "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef"
	if err := colonFP.Validate(); err != nil {
		t.Fatalf("colon-separated TLSCertFP should validate: %v", err)
	}

	// Invalid CloudConfig / NodeCloudBindings cases must fail Validate().
	badConfigs := []struct {
		name   string
		mutate func(*Config)
	}{
		{"unknown_provider", func(c *Config) { c.Cloud.Provider = "digitalocean" }},
		{"binding_bad_hetzner_id", func(c *Config) {
			c.Hub.NodeCloudBindings = map[string]CloudBindingConfig{"edge-1": {Provider: "hetzner", InstanceID: "not-digits"}}
		}},
		{"non_loopback_http_endpoint", func(c *Config) { c.Cloud.Endpoint = "http://pve.example.com:8006" }},
		{"endpoint_with_query", func(c *Config) { c.Cloud.Endpoint = "https://pve.example.com:8006?foo=bar" }},
		{"endpoint_with_fragment", func(c *Config) { c.Cloud.Endpoint = "https://pve.example.com:8006#frag" }},
		{"endpoint_with_userinfo", func(c *Config) { c.Cloud.Endpoint = "https://user:pass@pve.example.com:8006" }},
		{"non_loopback_http_webhook", func(c *Config) { c.Cloud.WebhookURL = "http://hooks.example.com/kill" }},
		{"tls_ca_traversal", func(c *Config) { c.Cloud.TLSCAFile = "/etc/vigil/../../etc/shadow" }},
		{"tls_ca_control_char", func(c *Config) { c.Cloud.TLSCAFile = "/etc/vigil/ca.pem\n" }},
		{"tls_cert_fp_short", func(c *Config) { c.Cloud.TLSCertFP = "SHA256:0123456789abcdef" }},
		{"tls_cert_fp_non_hex", func(c *Config) {
			c.Cloud.TLSCertFP = "SHA256:" + "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
		}},
		{"timeout_negative", func(c *Config) { c.Cloud.HTTPTimeoutSec = -1 }},
		{"timeout_excessive", func(c *Config) { c.Cloud.HTTPTimeoutSec = 601 }},
		{"binding_empty_node", func(c *Config) {
			c.Hub.NodeCloudBindings = map[string]CloudBindingConfig{"": {Provider: "hetzner", InstanceID: "123"}}
		}},
		{"binding_bad_provider", func(c *Config) {
			c.Hub.NodeCloudBindings = map[string]CloudBindingConfig{"edge-1": {Provider: "aws", InstanceID: "123"}}
		}},
		{"binding_bad_proxmox_id", func(c *Config) {
			c.Hub.NodeCloudBindings = map[string]CloudBindingConfig{"edge-1": {Provider: "proxmox", InstanceID: "100"}}
		}},
	}
	for _, tc := range badConfigs {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s", tc.name)
			}
		})
	}
}

func TestConfigHasPlaintextSecrets(t *testing.T) {
	dir := t.TempDir()

	// Empty path, missing file, and empty YAML return false.
	if ConfigHasPlaintextSecrets("") {
		t.Fatal("empty path should return false")
	}
	if ConfigHasPlaintextSecrets(filepath.Join(dir, "missing.yaml")) {
		t.Fatal("missing file should return false")
	}
	emptyPath := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if ConfigHasPlaintextSecrets(emptyPath) {
		t.Fatal("empty YAML should return false")
	}

	// Malformed YAML fails closed (returns true).
	badPath := filepath.Join(dir, "malformed.yaml")
	if err := os.WriteFile(badPath, []byte("provider: [unclosed\n"), 0o600); err != nil {
		t.Fatalf("write malformed: %v", err)
	}
	if !ConfigHasPlaintextSecrets(badPath) {
		t.Fatal("malformed YAML must fail closed (true)")
	}

	// Clean env-only config with passwordless PG DSN must return false even when secrets exist in env.
	t.Setenv("VIGIL_API_KEY", "sk-env-only")
	t.Setenv("VIGIL_DB_PASSWORD", "db-env-only")
	cleanPath := filepath.Join(dir, "clean.yaml")
	cleanYAML := `role: solo
node_name: vps-1
database:
  driver: postgres
  dsn: postgres://vigil@127.0.0.1:5432/vigil?sslmode=disable
provider:
  preset: openrouter
`
	if err := os.WriteFile(cleanPath, []byte(cleanYAML), 0o600); err != nil {
		t.Fatalf("write clean: %v", err)
	}
	if ConfigHasPlaintextSecrets(cleanPath) {
		t.Fatal("clean config without YAML secrets must return false even when env secrets are set")
	}

	// Libpq DSN without password returns false.
	libpqClean := filepath.Join(dir, "libpq-clean.yaml")
	if err := os.WriteFile(libpqClean, []byte("database:\n  dsn: \"host=127.0.0.1 user=vigil dbname=vigil\"\n"), 0o600); err != nil {
		t.Fatalf("write libpq clean: %v", err)
	}
	if ConfigHasPlaintextSecrets(libpqClean) {
		t.Fatal("passwordless libpq DSN must return false")
	}

	// Every single secret field must trigger true.
	secretCases := []struct {
		name string
		yaml string
	}{
		{"api_key", "provider:\n  api_key: sk-123\n"},
		{"tier2_api_key", "provider:\n  tier2_api_key: sk-t2\n"},
		{"fallback_api_key", "provider:\n  fallback_api_key: sk-fb\n"},
		{"bot_token", "telegram:\n  bot_token: 123:abc\n"},
		{"web_auth_token", "web:\n  auth_token: tok-1\n"},
		{"db_password", "database:\n  password: secret\n"},
		{"db_dsn_userinfo", "database:\n  dsn: postgres://vigil:secret@127.0.0.1:5432/vigil\n"},
		{"db_dsn_query", "database:\n  dsn: postgres://vigil@127.0.0.1:5432/vigil?password=secret\n"},
		{"db_dsn_query_unescaped_percent", "database:\n  dsn: postgres://vigil@127.0.0.1:5432/vigil?password=bad%2pass&sslmode=require\n"},
		{"db_dsn_unescaped_percent", "database:\n  dsn: postgres://vigil:p%ss@127.0.0.1:5432/vigil\n"},
		{"db_dsn_libpq", "database:\n  dsn: \"host=127.0.0.1 password='my secret' dbname=vigil\"\n"},
		{"cloud_api_token", "cloud:\n  api_token: hcloud-tok\n"},
		{"cloud_webhook_secret", "cloud:\n  webhook_secret: wh-sec\n"},
		{"cloud_webhook_headers", "cloud:\n  webhook_headers:\n    Authorization: Bearer xyz\n"},
		{"alert_webhook_url", "alerting:\n  alert_webhook_url: https://hooks.slack.com/services/T/B/SECRET\n"},
		{"alert_webhook_secret", "alerting:\n  alert_webhook_secret: alert-sec\n"},
	}
	for _, tc := range secretCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			if !ConfigHasPlaintextSecrets(p) {
				t.Fatalf("ConfigHasPlaintextSecrets(%s) = false, want true", tc.name)
			}
		})
	}
}

func TestOpenCodePresetRealisticPricingAndSaveDirPerms(t *testing.T) {
	def, ok := Presets["opencode"]
	if !ok {
		t.Fatal("missing opencode preset")
	}
	if def.InputCostPerM != 0.45 || def.OutputCostPerM != 1.80 || def.CachedInputCostPerM != 0.045 {
		t.Fatalf("unexpected opencode pricing: %+v", def)
	}

	cfg := DefaultConfig()
	if err := cfg.ApplyPreset("opencode"); err != nil {
		t.Fatalf("ApplyPreset(opencode): %v", err)
	}
	if cfg.Provider.InputCostPerM != 0.45 || cfg.Provider.OutputCostPerM != 1.80 || cfg.Provider.CachedInputCostPerM != 0.045 {
		t.Fatalf("applied opencode pricing mismatch: %+v", cfg.Provider)
	}

	// Pre-existing 0755 config dir is tightened to 0700 by Save().
	dir := filepath.Join(t.TempDir(), "etc-vigil")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("Chmod 0755: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected Save() to tighten dir perms to 0700, got %o", perm)
	}
}

func TestHigh10ConfigValidateProviderAlertBudgetCloudIDAndSSLPassword(t *testing.T) {
	// 1. Loopback proxy without preset (including :8080 and :4000) MUST load as Preset="custom"
	//    (NEVER auto-rewritten to "local") and clear OpenRouter flash prices so llm.Router maps
	//    custom+{0,0,0} to non-zero defaultPricingForModel(cfg.Model).
	dir := t.TempDir()
	for name, rawURL := range map[string]string{
		"litellm-proxy-4000.yaml": "http://127.0.0.1:4000/v1",
		"litellm-proxy-8080.yaml": "http://127.0.0.1:8080/v1",
	} {
		proxyPath := filepath.Join(dir, name)
		if err := os.WriteFile(proxyPath, []byte("provider:\n  base_url: "+rawURL+"\n  model: claude-3.7-sonnet\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		loadedProxy, err := Load(proxyPath)
		if err != nil {
			t.Fatalf("Load(%s): %v", name, err)
		}
		if loadedProxy.Provider.Preset != "custom" {
			t.Fatalf("%s preset = %q, want custom (never local)", name, loadedProxy.Provider.Preset)
		}
		if loadedProxy.Provider.InputCostPerM != 0 || loadedProxy.Provider.OutputCostPerM != 0 || loadedProxy.Provider.CachedInputCostPerM != 0 {
			t.Fatalf("%s should clear OpenRouter flash defaults so router applies model-aware pricing: %+v", name, loadedProxy.Provider)
		}
	}

	// Custom preset on loopback proxy also clears OpenRouter flash defaults so router resolves model pricing.
	customProxyPath := filepath.Join(dir, "custom-litellm.yaml")
	if err := os.WriteFile(customProxyPath, []byte("provider:\n  preset: custom\n  base_url: http://127.0.0.1:4000/v1\n  model: gpt-4o\n"), 0o600); err != nil {
		t.Fatalf("write custom-litellm.yaml: %v", err)
	}
	loadedCustomProxy, err := Load(customProxyPath)
	if err != nil {
		t.Fatalf("Load(custom-litellm): %v", err)
	}
	if loadedCustomProxy.Provider.Preset != "custom" {
		t.Fatalf("custom-litellm preset = %q, want custom", loadedCustomProxy.Provider.Preset)
	}
	if loadedCustomProxy.Provider.InputCostPerM != 0 || loadedCustomProxy.Provider.OutputCostPerM != 0 || loadedCustomProxy.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("custom preset without explicit costs should clear OpenRouter defaults so router resolves model pricing: %+v", loadedCustomProxy.Provider)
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

func TestV050High10LoopbackBaseURLNeverAutoRewritesToLocal(t *testing.T) {
	dir := t.TempDir()

	// 1. Paid proxy on 127.0.0.1:8080/v1 without preset MUST load as Preset="custom" (NOT "local"),
	//    with omitted costs zeroed only so OpenRouter flash pricing isn't inherited (router maps
	//    custom+{0,0,0} to defaultPricingForModel(cfg.Model)).
	proxyPath := filepath.Join(dir, "litellm-8080.yaml")
	if err := os.WriteFile(proxyPath, []byte("provider:\n  base_url: http://127.0.0.1:8080/v1\n  model: anthropic/claude-3.7-sonnet\n"), 0o600); err != nil {
		t.Fatalf("write litellm-8080.yaml: %v", err)
	}
	cfgProxy, err := Load(proxyPath)
	if err != nil {
		t.Fatalf("Load(litellm-8080): %v", err)
	}
	if cfgProxy.Provider.Preset != "custom" {
		t.Fatalf("base_url http://127.0.0.1:8080/v1 without preset loaded Preset=%q, want \"custom\"", cfgProxy.Provider.Preset)
	}
	if cfgProxy.Provider.InputCostPerM != 0 || cfgProxy.Provider.OutputCostPerM != 0 || cfgProxy.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("custom loopback without explicit costs should clear OpenRouter flash rates, got %+v", cfgProxy.Provider)
	}

	// 2. Explicit keyless local preset (ollama) with 127.0.0.1:11434/v1 stays Preset="ollama" and $0 cost.
	ollamaPath := filepath.Join(dir, "ollama.yaml")
	if err := os.WriteFile(ollamaPath, []byte("provider:\n  preset: ollama\n  base_url: http://127.0.0.1:11434/v1\n"), 0o600); err != nil {
		t.Fatalf("write ollama.yaml: %v", err)
	}
	cfgOllama, err := Load(ollamaPath)
	if err != nil {
		t.Fatalf("Load(ollama): %v", err)
	}
	if cfgOllama.Provider.Preset != "ollama" {
		t.Fatalf("explicit ollama Preset=%q, want \"ollama\"", cfgOllama.Provider.Preset)
	}
	if cfgOllama.Provider.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("explicit ollama BaseURL=%q, want http://127.0.0.1:11434/v1", cfgOllama.Provider.BaseURL)
	}
	if cfgOllama.Provider.InputCostPerM != 0 || cfgOllama.Provider.OutputCostPerM != 0 || cfgOllama.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("explicit ollama should have $0 cost, got %+v", cfgOllama.Provider)
	}
}

func TestV050Medium33StrictYAMLKnownFieldsRejectsTypos(t *testing.T) {
	dir := t.TempDir()

	// Empty and comment-only YAML must still load cleanly (io.EOF tolerated).
	for name, body := range map[string]string{
		"empty.yaml":        "",
		"comment_only.yaml": "# only comments\n\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := Load(p); err != nil {
			t.Fatalf("Load(%s) unexpected error: %v", name, err)
		}
	}

	// Unknown top-level and nested YAML keys (typos) MUST fail Load().
	typoCases := []struct {
		name string
		yaml string
	}{
		{"top_level_typo", "rol: solo\nnode_name: box-1\n"},
		{"top_level_unknown", "unknown_section:\n  foo: bar\n"},
		{"provider_typo", "provider:\n  preset: openrouter\n  modle: gpt-4o\n"},
		{"security_typo", "security:\n  auto_freze_enabled: true\n"},
		{"policy_typo", "policy:\n  auto_ban_ssh_brut: false\n"},
		{"database_typo", "database:\n  hostt: 127.0.0.1\n"},
	}
	for _, tc := range typoCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			_, err := Load(p)
			if err == nil {
				t.Fatalf("expected Load() error for unknown YAML field in %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), "not found in type") {
				t.Fatalf("expected yaml KnownFields error for %s, got: %v", tc.name, err)
			}
		})
	}
}

func TestV050Medium25DatabaseHostEnvComponentEncodingAndSanitizedSave(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vigil.yaml")
	if err := os.WriteFile(cfgPath, []byte("role: solo\nnode_name: compose-node\n"), 0o600); err != nil {
		t.Fatalf("write vigil.yaml: %v", err)
	}

	// Ensure URL env vars are unset so VIGIL_DATABASE_HOST branch runs.
	t.Setenv("VIGIL_DATABASE_URL", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("VIGIL_DATABASE_HOST", "postgres")
	t.Setenv("VIGIL_DATABASE_PORT", "")
	t.Setenv("VIGIL_DATABASE_USER", "")
	t.Setenv("VIGIL_DATABASE_PASSWORD", "p@ss:w/ord#1%2?")
	t.Setenv("VIGIL_DATABASE_NAME", "")
	t.Setenv("VIGIL_DATABASE_SSLMODE", "")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load with VIGIL_DATABASE_HOST: %v", err)
	}
	if cfg.Database.Driver != "postgres" || cfg.EffectiveDBDriver() != "postgres" {
		t.Fatalf("Driver=%q EffectiveDBDriver=%q, want postgres", cfg.Database.Driver, cfg.EffectiveDBDriver())
	}
	wantDSN := "postgres://vigil:p%40ss%3Aw%2Ford%231%252%3F@postgres:5432/vigil?sslmode=prefer"
	if cfg.Database.DSN != wantDSN {
		t.Fatalf("Database.DSN = %q, want %q", cfg.Database.DSN, wantDSN)
	}
	parsed, err := url.Parse(cfg.Database.DSN)
	if err != nil {
		t.Fatalf("url.Parse(DSN): %v", err)
	}
	gotPass, hasPass := parsed.User.Password()
	if !hasPass || gotPass != "p@ss:w/ord#1%2?" {
		t.Fatalf("parsed password = (%q, %v), want (%q, true)", gotPass, hasPass, "p@ss:w/ord#1%2?")
	}
	if redacted := cfg.Database.RedactedDSN(); strings.Contains(redacted, "p@ss") || strings.Contains(redacted, "p%40ss") {
		t.Fatalf("RedactedDSN leaked password: %q", redacted)
	}

	// Save() MUST NOT leak the env-constructed DSN, password, or driver into config.yaml.
	cfg.NodeName = "compose-node-saved"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	savedRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile saved: %v", err)
	}
	savedStr := string(savedRaw)
	for _, forbidden := range []string{"p@ss", "p%40ss", "postgres://vigil:", "driver: postgres"} {
		if strings.Contains(savedStr, forbidden) {
			t.Fatalf("Save leaked env-constructed DB value %q into config.yaml:\n%s", forbidden, savedStr)
		}
	}

	// Explicit port/user/name/sslmode overrides + IPv6 host.
	t.Setenv("VIGIL_DATABASE_HOST", "::1")
	t.Setenv("VIGIL_DATABASE_PORT", "5433")
	t.Setenv("VIGIL_DATABASE_USER", "custom_user")
	t.Setenv("VIGIL_DATABASE_NAME", "vigil_prod")
	t.Setenv("VIGIL_DATABASE_SSLMODE", "disable")
	cfgCustom, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load custom components: %v", err)
	}
	wantCustomDSN := "postgres://custom_user:p%40ss%3Aw%2Ford%231%252%3F@[::1]:5433/vigil_prod?sslmode=disable"
	if cfgCustom.Database.DSN != wantCustomDSN {
		t.Fatalf("custom Database.DSN = %q, want %q", cfgCustom.Database.DSN, wantCustomDSN)
	}

	// Precedence: DATABASE_URL and VIGIL_DATABASE_URL override VIGIL_DATABASE_HOST.
	t.Setenv("DATABASE_URL", "postgres://fromurl:pw@db.example:5432/urldb?sslmode=require")
	cfgURL, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load with DATABASE_URL precedence: %v", err)
	}
	if cfgURL.Database.DSN != "postgres://fromurl:pw@db.example:5432/urldb?sslmode=require" {
		t.Fatalf("DATABASE_URL should take precedence over VIGIL_DATABASE_HOST, got %q", cfgURL.Database.DSN)
	}
}

func TestPolicyAutoBanSSHBruteDefaultAndYAMLOptOut(t *testing.T) {
	// 1. DefaultConfig and zero-value PolicyConfig default AutoBanSSHBruteEnabled() to true.
	if !(PolicyConfig{}).AutoBanSSHBruteEnabled() {
		t.Fatal("zero-value PolicyConfig.AutoBanSSHBruteEnabled() = false, want true")
	}
	def := DefaultConfig()
	if def.Policy.AutoBanSSHBrute != nil {
		t.Fatalf("DefaultConfig().Policy.AutoBanSSHBrute = %v, want nil", *def.Policy.AutoBanSSHBrute)
	}
	if !def.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("DefaultConfig().Policy.AutoBanSSHBruteEnabled() = false, want true")
	}

	dir := t.TempDir()

	// 2. Existing YAML config without policy section gets safe auto-ban enabled out-of-the-box.
	legacyPath := filepath.Join(dir, "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("role: solo\nnode_name: vps-1\n"), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	legacyCfg, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy config: %v", err)
	}
	if !legacyCfg.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("legacy config without policy block should enable auto_ban_ssh_brute by default")
	}

	// 3. Explicit policy.auto_ban_ssh_brute: false opts out cleanly and round-trips via Save/Load.
	optOutPath := filepath.Join(dir, "optout.yaml")
	if err := os.WriteFile(optOutPath, []byte("role: solo\nnode_name: vps-2\npolicy:\n  auto_ban_ssh_brute: false\n"), 0o600); err != nil {
		t.Fatalf("write optout config: %v", err)
	}
	optOutCfg, err := Load(optOutPath)
	if err != nil {
		t.Fatalf("Load optout config: %v", err)
	}
	if optOutCfg.Policy.AutoBanSSHBrute == nil || *optOutCfg.Policy.AutoBanSSHBrute {
		t.Fatalf("expected Policy.AutoBanSSHBrute = false, got %+v", optOutCfg.Policy.AutoBanSSHBrute)
	}
	if optOutCfg.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("expected AutoBanSSHBruteEnabled() == false when opted out")
	}

	savedPath := filepath.Join(dir, "saved.yaml")
	if err := optOutCfg.Save(savedPath); err != nil {
		t.Fatalf("Save optout config: %v", err)
	}
	reloaded, err := Load(savedPath)
	if err != nil {
		t.Fatalf("Load saved optout config: %v", err)
	}
	if reloaded.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("expected reloaded config to preserve auto_ban_ssh_brute: false")
	}

	// 4. Explicit policy.auto_ban_ssh_brute: true round-trips as enabled.
	optInPath := filepath.Join(dir, "optin.yaml")
	if err := os.WriteFile(optInPath, []byte("role: solo\nnode_name: vps-3\npolicy:\n  auto_ban_ssh_brute: true\n"), 0o600); err != nil {
		t.Fatalf("write optin config: %v", err)
	}
	optInCfg, err := Load(optInPath)
	if err != nil {
		t.Fatalf("Load optin config: %v", err)
	}
	if optInCfg.Policy.AutoBanSSHBrute == nil || !*optInCfg.Policy.AutoBanSSHBrute || !optInCfg.Policy.AutoBanSSHBruteEnabled() {
		t.Fatalf("expected explicit auto_ban_ssh_brute: true, got %+v", optInCfg.Policy.AutoBanSSHBrute)
	}
}

func TestV052AIModeDefaultsNormalizationAndValidation(t *testing.T) {
	def := DefaultConfig()
	if def.Provider.AIMode != core.AIModeBalanced {
		t.Fatalf("DefaultConfig().Provider.AIMode = %q, want %q", def.Provider.AIMode, core.AIModeBalanced)
	}
	if got := def.Provider.EffectiveAIMode(); got != core.AIModeBalanced {
		t.Fatalf("EffectiveAIMode() = %q, want %q", got, core.AIModeBalanced)
	}

	for _, tc := range []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"eco", core.AIModeEco, true},
		{" BALANCED ", core.AIModeBalanced, true},
		{"Deep", core.AIModeDeep, true},
		{"", "", false},
		{"turbo", "", false},
	} {
		got, ok := NormalizeAIMode(tc.in)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("NormalizeAIMode(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}

	var empty ProviderConfig
	if got := empty.EffectiveAIMode(); got != core.AIModeBalanced {
		t.Fatalf("empty EffectiveAIMode() = %q, want %q", got, core.AIModeBalanced)
	}

	cfg := DefaultConfig()
	cfg.Provider.AIMode = "  ECO "
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate valid ai_mode: %v", err)
	}
	if cfg.Provider.AIMode != core.AIModeEco {
		t.Fatalf("Validate should normalize ai_mode in place, got %q", cfg.Provider.AIMode)
	}

	cfg.Provider.AIMode = "invalid-mode"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate must reject unsupported provider.ai_mode")
	}
}

func TestConfigSavePreserves0750DirAnd0640FileWhileTighteningLooseModes(t *testing.T) {
	base := t.TempDir()

	// 1. Intentional 0750 dir + 0640 config file (e.g. /etc/vigil/config.yaml root:vigil)
	//    MUST stay 0750 / 0640 across Save().
	sharedDir := filepath.Join(base, "etc-vigil")
	if err := os.MkdirAll(sharedDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sharedDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sharedDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("role: hub\nnode_name: hub-1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o640); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.NodeName = "hub-1"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save existing 0640: %v", err)
	}

	dirInfo, err := os.Stat(sharedDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o750 {
		t.Fatalf("expected 0750 dir preserved across Save(), got %04o", perm)
	}
	fileInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o640 {
		t.Fatalf("expected 0640 file preserved across Save(), got %04o", perm)
	}

	// 2. Loose 0755 dir + 0644 file MUST tighten to 0700 / 0600.
	looseDir := filepath.Join(base, "loose-dir")
	if err := os.MkdirAll(looseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	looseCfg := filepath.Join(looseDir, "config.yaml")
	if err := os.WriteFile(looseCfg, []byte("role: solo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseCfg, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(looseCfg); err != nil {
		t.Fatalf("Save loose 0644: %v", err)
	}
	if dInfo, _ := os.Stat(looseDir); dInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected loose 0755 dir tightened to 0700, got %04o", dInfo.Mode().Perm())
	}
	if fInfo, _ := os.Stat(looseCfg); fInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected loose 0644 file tightened to 0600, got %04o", fInfo.Mode().Perm())
	}
}

func TestHubRuntimeStateSaveAndApplyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", HubRuntimeStateFilename)

	// Missing state file is a clean no-op.
	base := DefaultConfig()
	base.Role = core.RoleHub
	if applied, err := ApplyHubRuntimeState(statePath, base); err != nil || applied {
		t.Fatalf("ApplyHubRuntimeState(missing) = (%v, %v), want (false, nil)", applied, err)
	}

	// Simulate VIGIL_API_KEY from vigil.env alongside Web UI changes to model & autonomous_mode.
	t.Setenv("VIGIL_API_KEY", "env-injected-secret")
	cfg := DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.ApplyEnvOverrides()
	cfg.Provider.Preset = "deepseek"
	cfg.Provider.BaseURL = "https://api.deepseek.com/v1"
	cfg.Provider.Model = "deepseek-reasoner"
	cfg.Provider.AIMode = core.AIModeDeep
	cfg.Policy.AutonomousMode = true

	if err := SaveHubRuntimeState(statePath, cfg); err != nil {
		t.Fatalf("SaveHubRuntimeState: %v", err)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "env-injected-secret") {
		t.Fatalf("SaveHubRuntimeState leaked env-injected API key:\n%s", string(raw))
	}
	if stInfo, sErr := os.Stat(statePath); sErr != nil || stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on hub-state.yaml, got err=%v mode=%v", sErr, stInfo)
	}

	// Reload onto fresh base config with env override still active.
	reloaded := DefaultConfig()
	reloaded.Role = core.RoleHub
	reloaded.Policy.AutonomousMode = false
	applied, err := ApplyHubRuntimeState(statePath, reloaded)
	if err != nil || !applied {
		t.Fatalf("ApplyHubRuntimeState: applied=%v err=%v", applied, err)
	}
	if reloaded.Provider.Model != "deepseek-reasoner" || reloaded.Provider.AIMode != core.AIModeDeep ||
		!reloaded.Policy.AutonomousMode || reloaded.Provider.APIKey != "env-injected-secret" {
		t.Fatalf("unexpected reloaded Hub state: provider=%+v autonomous=%v", reloaded.Provider, reloaded.Policy.AutonomousMode)
	}

	// Verify explicit false autonomous_mode overrides true base config.
	t.Setenv("VIGIL_API_KEY", "")
	offCfg := DefaultConfig()
	offCfg.Role = core.RoleHub
	offCfg.Provider.Preset = "openrouter"
	offCfg.Provider.Model = "openai/gpt-4o-mini"
	offCfg.Provider.AIMode = core.AIModeEco
	offCfg.Policy.AutonomousMode = false
	if err := SaveHubRuntimeState(statePath, offCfg); err != nil {
		t.Fatalf("SaveHubRuntimeState(false): %v", err)
	}
	baseTrue := DefaultConfig()
	baseTrue.Policy.AutonomousMode = true
	if applied, err := ApplyHubRuntimeState(statePath, baseTrue); err != nil || !applied {
		t.Fatalf("ApplyHubRuntimeState(false): applied=%v err=%v", applied, err)
	}
	if baseTrue.Policy.AutonomousMode {
		t.Fatal("expected explicit false autonomous_mode in hub-state.yaml to override base config")
	}
	if baseTrue.Provider.AIMode != core.AIModeEco {
		t.Fatalf("expected ai_mode=eco, got %q", baseTrue.Provider.AIMode)
	}
}
