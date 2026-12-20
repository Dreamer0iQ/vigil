package config

import (
	"os"
	"path/filepath"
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

	// Custom preset with a remote URL retains DefaultConfig pricing when costs are omitted.
	pRemote := filepath.Join(dir, "custom-remote.yaml")
	if err := os.WriteFile(pRemote, []byte("provider:\n  preset: custom\n  base_url: https://llm.example.com/v1\n  model: prod-model\n"), 0o600); err != nil {
		t.Fatalf("write remote custom yaml: %v", err)
	}
	loadedRemote, err := Load(pRemote)
	if err != nil {
		t.Fatalf("Load remote custom: %v", err)
	}
	if loadedRemote.Provider.InputCostPerM != 0.15 || loadedRemote.Provider.OutputCostPerM != 0.60 {
		t.Fatalf("remote custom URL should preserve default pricing, got %+v", loadedRemote.Provider)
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

	// 1. Loopback provider.base_url without an explicit provider.preset must default
	//    pricing to $0 instead of inheriting DefaultConfig's OpenRouter $0.15/$0.60 rates.
	for i, rawURL := range []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8000/v1",
		"http://[::1]:1234/v1",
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
		if loaded.Provider.Preset != "local" {
			t.Fatalf("loopback %s without preset should set Preset=\"local\", got %q", rawURL, loaded.Provider.Preset)
		}
		if loaded.Provider.InputCostPerM != 0 || loaded.Provider.OutputCostPerM != 0 || loaded.Provider.CachedInputCostPerM != 0 {
			t.Fatalf("loopback %s without preset should default to $0 pricing, got %+v", rawURL, loaded.Provider)
		}
	}

	// Explicit non-zero pricing on loopback base_url without preset must still be honored
	// while still clearing the stale "openrouter" preset to "local".
	pExplicit := filepath.Join(dir, "loopback-nopreset-explicit.yaml")
	if err := os.WriteFile(pExplicit, []byte("provider:\n  base_url: http://127.0.0.1:11434/v1\n  model: billed\n  input_cost_per_m: 0.5\n  output_cost_per_m: 1.5\n"), 0o600); err != nil {
		t.Fatalf("write explicit yaml: %v", err)
	}
	loadedExplicit, err := Load(pExplicit)
	if err != nil {
		t.Fatalf("Load explicit: %v", err)
	}
	if loadedExplicit.Provider.Preset != "local" {
		t.Fatalf("preset-less loopback with explicit costs should set Preset=\"local\", got %q", loadedExplicit.Provider.Preset)
	}
	if loadedExplicit.Provider.InputCostPerM != 0.5 || loadedExplicit.Provider.OutputCostPerM != 1.5 || loadedExplicit.Provider.CachedInputCostPerM != 0 {
		t.Fatalf("explicit costs on preset-less loopback should be preserved, got %+v", loadedExplicit.Provider)
	}

	// Remote base_url without preset preserves default OpenRouter pricing.
	pRemote := filepath.Join(dir, "remote-nopreset.yaml")
	if err := os.WriteFile(pRemote, []byte("provider:\n  base_url: https://api.example.com/v1\n  model: remote-m\n"), 0o600); err != nil {
		t.Fatalf("write remote yaml: %v", err)
	}
	loadedRemote, err := Load(pRemote)
	if err != nil {
		t.Fatalf("Load remote: %v", err)
	}
	if loadedRemote.Provider.InputCostPerM != 0.15 || loadedRemote.Provider.OutputCostPerM != 0.60 {
		t.Fatalf("remote base_url without preset should keep default pricing, got %+v", loadedRemote.Provider)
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
			yaml:       "provider:\n  base_url: http://192.168.1.50:8000/v1\n  model: qwen2.5-32b\n",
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
			name:       "loopback_no_preset_stays_local",
			yaml:       "provider:\n  base_url: http://127.0.0.1:8000/v1\n  model: local-model\n",
			wantPreset: "local",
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
