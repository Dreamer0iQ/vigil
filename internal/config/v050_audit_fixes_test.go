package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
