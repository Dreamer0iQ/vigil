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
		cfg.Database.SSLMode != "disable" || cfg.Database.MaxConns != 10 {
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
	ipv6 := DatabaseConfig{Host: "::1", Port: 5432, User: "vigil", Name: "vigil", SSLMode: "disable"}
	if got := ipv6.EffectiveDSN(); got != "postgres://vigil@[::1]:5432/vigil?sslmode=disable" {
		t.Fatalf("IPv6 EffectiveDSN() = %q", got)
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
	cfg.Security.AllowPorts = []int{22, 443}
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
