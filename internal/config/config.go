// Package config loads, applies presets, overrides from environment,
// and atomically persists vigil YAML configuration.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"vigil/internal/core"
)

// PresetDef holds default endpoint and model values for a named LLM provider preset.
type PresetDef struct {
	BaseURL             string
	Model               string
	InputCostPerM       float64
	OutputCostPerM      float64
	CachedInputCostPerM float64
}

// Presets lists built-in OpenAI-compatible LLM provider presets.
var Presets = map[string]PresetDef{
	"openrouter": {
		BaseURL:             "https://openrouter.ai/api/v1",
		Model:               "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:       0.10,
		OutputCostPerM:      0.28,
		CachedInputCostPerM: 0.02,
	},
	"deepseek": {
		BaseURL:             "https://api.deepseek.com/v1",
		Model:               "deepseek-flash",
		InputCostPerM:       0.14,
		OutputCostPerM:      0.28,
		CachedInputCostPerM: 0.014,
	},
	"custom": {},
}

// Config is the root configuration document for vigil.
type Config struct {
	Role      core.Role       `yaml:"role" json:"role"`
	NodeName  string          `yaml:"node_name" json:"node_name"`
	DataDir   string          `yaml:"data_dir" json:"data_dir"`
	Provider  ProviderConfig  `yaml:"provider" json:"provider"`
	Telegram  TelegramConfig  `yaml:"telegram" json:"telegram"`
	Web       WebConfig       `yaml:"web" json:"web"`
	Hub       HubConfig       `yaml:"hub" json:"hub"`
	Security  SecurityConfig  `yaml:"security" json:"security"`
	Cloud     CloudConfig     `yaml:"cloud" json:"cloud"`
	Intervals IntervalsConfig `yaml:"intervals" json:"intervals"`
}

// ProviderConfig configures primary and optional Tier-2 LLM providers and budget limits.
type ProviderConfig struct {
	Preset              string  `yaml:"preset" json:"preset"`
	BaseURL             string  `yaml:"base_url" json:"base_url"`
	APIKey              string  `yaml:"api_key" json:"api_key"`
	Model               string  `yaml:"model" json:"model"`
	Tier2Enabled        bool    `yaml:"tier2_enabled" json:"tier2_enabled"`
	Tier2BaseURL        string  `yaml:"tier2_base_url" json:"tier2_base_url"`
	Tier2APIKey         string  `yaml:"tier2_api_key" json:"tier2_api_key"`
	Tier2Model          string  `yaml:"tier2_model" json:"tier2_model"`
	DailyBudgetUSD      float64 `yaml:"daily_budget_usd" json:"daily_budget_usd"`
	InputCostPerM       float64 `yaml:"input_cost_per_m" json:"input_cost_per_m"`
	OutputCostPerM      float64 `yaml:"output_cost_per_m" json:"output_cost_per_m"`
	CachedInputCostPerM float64 `yaml:"cached_input_cost_per_m" json:"cached_input_cost_per_m"`
}

// TelegramConfig configures Telegram bot alerting and operator access control.
type TelegramConfig struct {
	BotToken        string  `yaml:"bot_token" json:"bot_token"`
	AllowedChatIDs  []int64 `yaml:"allowed_chat_ids" json:"allowed_chat_ids"`
	QuietHoursStart int     `yaml:"quiet_hours_start" json:"quiet_hours_start"`
	QuietHoursEnd   int     `yaml:"quiet_hours_end" json:"quiet_hours_end"`
	DigestHourUTC   int     `yaml:"digest_hour_utc" json:"digest_hour_utc"`
}

// WebConfig configures the embedded HTTP dashboard server.
type WebConfig struct {
	Listen    string `yaml:"listen" json:"listen"`
	AuthToken string `yaml:"auth_token" json:"auth_token"`
	Theme     string `yaml:"theme" json:"theme"`
}

// HubConfig configures hub listener or node-to-hub transport and authentication.
type HubConfig struct {
	Listen              string `yaml:"listen" json:"listen"`
	URL                 string `yaml:"url" json:"url"`
	KeyPath             string `yaml:"key_path" json:"key_path"`
	PinnedHubFP         string `yaml:"pinned_hub_fp" json:"pinned_hub_fp"`
	HeartbeatTimeoutSec int    `yaml:"heartbeat_timeout_sec" json:"heartbeat_timeout_sec"`
	TLSCertPath         string `yaml:"tls_cert_path" json:"tls_cert_path"`
	TLSKeyPath          string `yaml:"tls_key_path" json:"tls_key_path"`
}

// SecurityConfig defines guardrails, canary paths, deadman timers, and log watches.
type SecurityConfig struct {
	OwnerSSHFingerprints []string `yaml:"owner_ssh_fingerprints" json:"owner_ssh_fingerprints"`
	AutoFreezeEnabled    bool     `yaml:"auto_freeze_enabled" json:"auto_freeze_enabled"`
	CanaryPaths          []string `yaml:"canary_paths" json:"canary_paths"`
	AllowPorts           []int    `yaml:"allow_ports" json:"allow_ports"`
	DeadmanMinutes       int      `yaml:"deadman_minutes" json:"deadman_minutes"`
	TrustTTLDays         int      `yaml:"trust_ttl_days" json:"trust_ttl_days"`
	WatchLogPaths        []string `yaml:"watch_log_paths" json:"watch_log_paths"`
}

// CloudConfig configures out-of-band cloud provider kill/firewall/snapshot controls.
type CloudConfig struct {
	Provider       string            `yaml:"provider" json:"provider"`
	APIToken       string            `yaml:"api_token" json:"api_token"`
	Endpoint       string            `yaml:"endpoint" json:"endpoint"`
	InstanceID     string            `yaml:"instance_id" json:"instance_id"`
	FirewallID     string            `yaml:"firewall_id" json:"firewall_id"`
	WebhookURL     string            `yaml:"webhook_url" json:"webhook_url"`
	WebhookHeaders map[string]string `yaml:"webhook_headers" json:"webhook_headers"`
}

// IntervalsConfig sets collector polling intervals.
type IntervalsConfig struct {
	SurvivalSec  int `yaml:"survival_sec" json:"survival_sec"`
	ExposureSec  int `yaml:"exposure_sec" json:"exposure_sec"`
	ServicesSec  int `yaml:"services_sec" json:"services_sec"`
	IntrusionSec int `yaml:"intrusion_sec" json:"intrusion_sec"`
	VulnsHours   int `yaml:"vulns_hours" json:"vulns_hours"`
	DDOSec       int `yaml:"ddos_sec" json:"ddos_sec"`
}

// DefaultConfig returns a Config populated with safe, working defaults.
func DefaultConfig() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "local"
	}
	cfg := &Config{
		Role:     core.RoleSolo,
		NodeName: hostname,
		DataDir:  "/var/lib/vigil",
		Provider: ProviderConfig{
			Preset:         "openrouter",
			DailyBudgetUSD: 2.0,
		},
		Telegram: TelegramConfig{
			DigestHourUTC: 8,
		},
		Web: WebConfig{
			Listen: "127.0.0.1:9090",
			Theme:  "dark",
		},
		Hub: HubConfig{
			Listen:              "0.0.0.0:8443",
			HeartbeatTimeoutSec: 60,
		},
		Security: SecurityConfig{
			AutoFreezeEnabled: false,
			DeadmanMinutes:    5,
			TrustTTLDays:      30,
		},
		Cloud: CloudConfig{},
		Intervals: IntervalsConfig{
			SurvivalSec:  10,
			ExposureSec:  30,
			ServicesSec:  30,
			IntrusionSec: 60,
			VulnsHours:   6,
			DDOSec:       15,
		},
	}
	_ = cfg.ApplyPreset("openrouter")
	return cfg
}

// ApplyPreset updates Provider settings from a named preset (openrouter, deepseek, custom).
// Unknown presets return an error.
func (c *Config) ApplyPreset(preset string) error {
	name := strings.ToLower(strings.TrimSpace(preset))
	def, ok := Presets[name]
	if !ok {
		return fmt.Errorf("unknown provider preset %q", preset)
	}
	c.Provider.Preset = name
	if name == "custom" {
		return nil
	}
	c.Provider.BaseURL = def.BaseURL
	c.Provider.Model = def.Model
	c.Provider.InputCostPerM = def.InputCostPerM
	c.Provider.OutputCostPerM = def.OutputCostPerM
	c.Provider.CachedInputCostPerM = def.CachedInputCostPerM
	return nil
}

// ApplyEnvOverrides applies supported VIGIL_* environment variables onto the config.
func (c *Config) ApplyEnvOverrides() {
	if v := os.Getenv("VIGIL_API_KEY"); v != "" {
		c.Provider.APIKey = v
	}
	if v := os.Getenv("VIGIL_TG_TOKEN"); v != "" {
		c.Telegram.BotToken = v
	}
	if v := os.Getenv("VIGIL_WEB_TOKEN"); v != "" {
		c.Web.AuthToken = v
	}
	if v := os.Getenv("VIGIL_CLOUD_TOKEN"); v != "" {
		c.Cloud.APIToken = v
	}
}

// Load reads YAML configuration from path on top of DefaultConfig defaults,
// then applies preset defaults if BaseURL/Model are empty and VIGIL_* env overrides.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	// Clear preset-populated URL/model before unmarshaling so explicit preset overrides work cleanly.
	explicitPreset := struct {
		Provider struct {
			Preset  string `yaml:"preset"`
			BaseURL string `yaml:"base_url"`
			Model   string `yaml:"model"`
		} `yaml:"provider"`
	}{}
	_ = yaml.Unmarshal(data, &explicitPreset)

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	if explicitPreset.Provider.Preset != "" {
		preset := strings.ToLower(strings.TrimSpace(explicitPreset.Provider.Preset))
		if def, ok := Presets[preset]; ok && preset != "custom" {
			if explicitPreset.Provider.BaseURL == "" {
				cfg.Provider.BaseURL = def.BaseURL
			}
			if explicitPreset.Provider.Model == "" {
				cfg.Provider.Model = def.Model
			}
		}
		cfg.Provider.Preset = preset
	}

	cfg.ApplyEnvOverrides()
	return cfg, nil
}

// Save writes cfg atomically as YAML to path with 0600 permissions.
func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".vigil-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename config into place: %w", err)
	}
	cleanup = false
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod config: %w", err)
	}
	return nil
}
