// Package config loads, applies presets, overrides from environment,
// and atomically persists vigil YAML configuration.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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
		InputCostPerM:       0.15,
		OutputCostPerM:      0.60,
		CachedInputCostPerM: 0.003,
	},
	"deepseek": {
		BaseURL:             "https://api.deepseek.com/v1",
		Model:               "deepseek-flash",
		InputCostPerM:       0.15,
		OutputCostPerM:      0.60,
		CachedInputCostPerM: 0.003,
	},
	"opencode": {
		BaseURL:             "https://opencode.ai/zen/go/v1",
		Model:               "deepseek-v4.1-flash-fast",
		InputCostPerM:       0.15,
		OutputCostPerM:      0.60,
		CachedInputCostPerM: 0.003,
	},
	"ollama": {
		BaseURL:             "http://127.0.0.1:11434/v1",
		Model:               "qwen2.5:7b",
		InputCostPerM:       0,
		OutputCostPerM:      0,
		CachedInputCostPerM: 0,
	},
	"vllm": {
		BaseURL:             "http://127.0.0.1:8000/v1",
		Model:               "default",
		InputCostPerM:       0,
		OutputCostPerM:      0,
		CachedInputCostPerM: 0,
	},
	"lmstudio": {
		BaseURL:             "http://127.0.0.1:1234/v1",
		Model:               "local-model",
		InputCostPerM:       0,
		OutputCostPerM:      0,
		CachedInputCostPerM: 0,
	},
	"local": {
		BaseURL:             "http://127.0.0.1:8080/v1",
		Model:               "local-model",
		InputCostPerM:       0,
		OutputCostPerM:      0,
		CachedInputCostPerM: 0,
	},
	"custom": {},
}

// Config is the root configuration document for vigil.
type Config struct {
	Role      core.Role       `yaml:"role" json:"role"`
	NodeName  string          `yaml:"node_name" json:"node_name"`
	DataDir   string          `yaml:"data_dir" json:"data_dir"`
	Database  DatabaseConfig  `yaml:"database" json:"database"`
	Provider  ProviderConfig  `yaml:"provider" json:"provider"`
	Telegram  TelegramConfig  `yaml:"telegram" json:"telegram"`
	Web       WebConfig       `yaml:"web" json:"web"`
	Hub       HubConfig       `yaml:"hub" json:"hub"`
	Security  SecurityConfig  `yaml:"security" json:"security"`
	Cloud     CloudConfig     `yaml:"cloud" json:"cloud"`
	Alerting  AlertingConfig  `yaml:"alerting,omitempty" json:"alerting,omitempty"`
	Intervals IntervalsConfig `yaml:"intervals" json:"intervals"`

	env envOverrides `yaml:"-" json:"-"`
}

type envOverrides struct {
	hasDatabaseDSN        bool
	origDatabaseDSN       string
	appliedDatabaseDSN    string
	hasProviderAPIKey     bool
	origProviderAPIKey    string
	appliedProviderKey    string
	hasFallbackAPIKey     bool
	origFallbackAPIKey    string
	appliedFallbackKey    string
	hasTelegramBotToken   bool
	origTelegramToken     string
	appliedTelegramTok    string
	hasWebAuthToken       bool
	origWebAuthToken      string
	appliedWebAuthToken   string
	hasCloudAPIToken      bool
	origCloudAPIToken     string
	appliedCloudToken     string
	hasCloudWebhookSecret bool
	origCloudWebhookSec   string
	appliedCloudWebSec    string
	hasAlertWebhookSecret bool
	origAlertWebhookSec   string
	appliedAlertWebSec    string
}

// DatabaseConfig configures PostgreSQL connectivity, pooling, and retention.
type DatabaseConfig struct {
	DSN                    string `yaml:"dsn" json:"dsn"`
	Host                   string `yaml:"host" json:"host"`
	Port                   int    `yaml:"port" json:"port"`
	User                   string `yaml:"user" json:"user"`
	Password               string `yaml:"password" json:"password"`
	Name                   string `yaml:"name" json:"name"`
	SSLMode                string `yaml:"sslmode" json:"sslmode"`
	MaxConns               int    `yaml:"max_conns" json:"max_conns"`
	RetentionMetricsDays   int    `yaml:"retention_metrics_days" json:"retention_metrics_days"`
	RetentionStepsDays     int    `yaml:"retention_steps_days" json:"retention_steps_days"`
	RetentionUsageDays     int    `yaml:"retention_usage_days" json:"retention_usage_days"`
	RetentionIncidentsDays int    `yaml:"retention_incidents_days" json:"retention_incidents_days"`
}

// RetentionPolicy returns a core.RetentionPolicy populated from the configured retention windows.
func (d DatabaseConfig) RetentionPolicy() core.RetentionPolicy {
	return core.RetentionPolicy{
		MetricsDays:           d.RetentionMetricsDays,
		AgentStepsDays:        d.RetentionStepsDays,
		LLMUsageDays:          d.RetentionUsageDays,
		ResolvedIncidentsDays: d.RetentionIncidentsDays,
	}
}

func isLoopbackDBHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(strings.ToLower(host), "[]"))
	if h == "" || h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func defaultSSLModeForHost(host string) string {
	if isLoopbackDBHost(host) {
		return "disable"
	}
	return "prefer"
}

// EffectiveSSLMode returns the configured SSLMode when non-empty, otherwise
// "disable" for loopback hosts (localhost, 127.0.0.1, ::1) and "prefer" for
// remote PostgreSQL hosts.
func (d DatabaseConfig) EffectiveSSLMode() string {
	if m := strings.TrimSpace(d.SSLMode); m != "" {
		return m
	}
	return defaultSSLModeForHost(d.Host)
}

// EffectiveDSN returns DSN if set, otherwise builds a URL-escaped postgres:// DSN from individual fields.
// Explicit sslmode in DSN or DatabaseConfig.SSLMode is always honored; otherwise loopback hosts default
// to sslmode=disable and remote hosts default to sslmode=prefer.
func (d DatabaseConfig) EffectiveDSN() string {
	if raw := strings.TrimSpace(d.DSN); raw != "" {
		u, err := url.Parse(raw)
		if err == nil && (strings.EqualFold(u.Scheme, "postgres") || strings.EqualFold(u.Scheme, "postgresql")) {
			q := u.Query()
			hasSSLMode := false
			for k := range q {
				if strings.EqualFold(k, "sslmode") {
					hasSSLMode = true
					break
				}
			}
			if !hasSSLMode {
				sslmode := strings.TrimSpace(d.SSLMode)
				if sslmode == "" {
					sslmode = defaultSSLModeForHost(u.Hostname())
				}
				q.Set("sslmode", sslmode)
				u.RawQuery = q.Encode()
				return u.String()
			}
		}
		return raw
	}
	host := strings.TrimSpace(d.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port <= 0 {
		port = 5432
	}
	user := d.User
	if user == "" {
		user = "vigil"
	}
	name := d.Name
	if name == "" {
		name = "vigil"
	}
	sslmode := d.EffectiveSSLMode()
	u := url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + strings.TrimPrefix(name, "/"),
	}
	if d.Password != "" {
		u.User = url.UserPassword(user, d.Password)
	} else {
		u.User = url.User(user)
	}
	q := u.Query()
	q.Set("sslmode", sslmode)
	u.RawQuery = q.Encode()
	return u.String()
}

// RedactedDSN returns EffectiveDSN with any password replaced by "***".
func (d DatabaseConfig) RedactedDSN() string {
	raw := d.EffectiveDSN()
	u, err := url.Parse(raw)
	if err == nil && u.Scheme != "" {
		const placeholder = "__VIGIL_REDACTED__"
		redacted := false
		if u.User != nil {
			if _, hasPass := u.User.Password(); hasPass {
				u.User = url.UserPassword(u.User.Username(), placeholder)
				redacted = true
			}
		}
		if u.RawQuery != "" {
			q := u.Query()
			queryModified := false
			for k := range q {
				if strings.EqualFold(k, "password") {
					q.Set(k, placeholder)
					queryModified = true
					redacted = true
				}
			}
			if queryModified {
				u.RawQuery = q.Encode()
			}
		}
		if redacted {
			return strings.ReplaceAll(u.String(), placeholder, "***")
		}
		return u.String()
	}
	return redactLibpqDSN(raw)
}

func redactLibpqDSN(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	n := len(raw)
	i := 0
	for i < n {
		wsStart := i
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		b.WriteString(raw[wsStart:i])
		if i >= n {
			break
		}

		tokStart := i
		for i < n && raw[i] != '=' && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' {
			i++
		}
		key := raw[tokStart:i]

		j := i
		for j < n && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\n' || raw[j] == '\r') {
			j++
		}
		if j >= n || raw[j] != '=' {
			b.WriteString(raw[tokStart:i])
			continue
		}
		i = j + 1
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}

		if i < n && (raw[i] == '\'' || raw[i] == '"') {
			quote := raw[i]
			i++
			for i < n {
				if raw[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if raw[i] == quote {
					i++
					break
				}
				i++
			}
		} else {
			for i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' {
				if raw[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
		}

		if strings.EqualFold(key, "password") {
			b.WriteString(key)
			b.WriteString("=***")
		} else {
			b.WriteString(raw[tokStart:i])
		}
	}
	return b.String()
}

// ProviderConfig configures primary, optional Tier-2, and optional failover LLM providers and budget limits.
type ProviderConfig struct {
	Preset                   string  `yaml:"preset" json:"preset"`
	BaseURL                  string  `yaml:"base_url" json:"base_url"`
	APIKey                   string  `yaml:"api_key" json:"api_key"`
	Model                    string  `yaml:"model" json:"model"`
	Tier2Enabled             bool    `yaml:"tier2_enabled" json:"tier2_enabled"`
	Tier2Preset              string  `yaml:"tier2_preset,omitempty" json:"tier2_preset,omitempty"`
	Tier2BaseURL             string  `yaml:"tier2_base_url" json:"tier2_base_url"`
	Tier2APIKey              string  `yaml:"tier2_api_key" json:"tier2_api_key"`
	Tier2Model               string  `yaml:"tier2_model" json:"tier2_model"`
	Tier2InputCostPerM       float64 `yaml:"tier2_input_cost_per_m,omitempty" json:"tier2_input_cost_per_m,omitempty"`
	Tier2OutputCostPerM      float64 `yaml:"tier2_output_cost_per_m,omitempty" json:"tier2_output_cost_per_m,omitempty"`
	Tier2CachedInputCostPerM float64 `yaml:"tier2_cached_input_cost_per_m,omitempty" json:"tier2_cached_input_cost_per_m,omitempty"`
	FallbackPreset           string  `yaml:"fallback_preset,omitempty" json:"fallback_preset,omitempty"`
	FallbackBaseURL          string  `yaml:"fallback_base_url,omitempty" json:"fallback_base_url,omitempty"`
	FallbackModel            string  `yaml:"fallback_model,omitempty" json:"fallback_model,omitempty"`
	FallbackAPIKey           string  `yaml:"fallback_api_key,omitempty" json:"fallback_api_key,omitempty"`
	DailyBudgetUSD           float64 `yaml:"daily_budget_usd" json:"daily_budget_usd"`
	InputCostPerM            float64 `yaml:"input_cost_per_m" json:"input_cost_per_m"`
	OutputCostPerM           float64 `yaml:"output_cost_per_m" json:"output_cost_per_m"`
	CachedInputCostPerM      float64 `yaml:"cached_input_cost_per_m" json:"cached_input_cost_per_m"`
}

// TelegramConfig configures Telegram bot alerting and operator access control.
type TelegramConfig struct {
	BotToken        string  `yaml:"bot_token" json:"bot_token"`
	AllowedChatIDs  []int64 `yaml:"allowed_chat_ids" json:"allowed_chat_ids"`
	QuietHoursStart int     `yaml:"quiet_hours_start" json:"quiet_hours_start"`
	QuietHoursEnd   int     `yaml:"quiet_hours_end" json:"quiet_hours_end"`
	DigestHourUTC   int     `yaml:"digest_hour_utc" json:"digest_hour_utc"`
	Lang            string  `yaml:"lang" json:"lang"`
}

// NormalizeLang validates and normalizes a Telegram UI language code ("en" or "ru"),
// defaulting to "en" for empty or unsupported values.
func NormalizeLang(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "ru":
		return "ru"
	default:
		return "en"
	}
}

// WebConfig configures the embedded HTTP dashboard server.
type WebConfig struct {
	Listen         string   `yaml:"listen" json:"listen"`
	AuthToken      string   `yaml:"auth_token" json:"auth_token"`
	Theme          string   `yaml:"theme" json:"theme"`
	TLSCertPath    string   `yaml:"tls_cert_path,omitempty" json:"tls_cert_path,omitempty"`
	TLSKeyPath     string   `yaml:"tls_key_path,omitempty" json:"tls_key_path,omitempty"`
	MetricsPublic  bool     `yaml:"metrics_public,omitempty" json:"metrics_public,omitempty"`
	TrustedProxies []string `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
}

// CloudBindingConfig maps an enrolled node to a Hub-operator-assigned cloud
// provider and instance ID for Layer-4 kill-switch / firewall isolation.
type CloudBindingConfig struct {
	Provider   string `yaml:"provider" json:"provider"`
	InstanceID string `yaml:"instance_id" json:"instance_id"`
}

// HubConfig configures hub listener or node-to-hub transport and authentication.
type HubConfig struct {
	Listen              string                        `yaml:"listen" json:"listen"`
	URL                 string                        `yaml:"url" json:"url"`
	KeyPath             string                        `yaml:"key_path" json:"key_path"`
	PinnedHubFP         string                        `yaml:"pinned_hub_fp" json:"pinned_hub_fp"`
	HubTLSCertFP        string                        `yaml:"hub_tls_cert_fp,omitempty" json:"hub_tls_cert_fp,omitempty"`
	TLSCAFile           string                        `yaml:"tls_ca_file,omitempty" json:"tls_ca_file,omitempty"`
	HeartbeatTimeoutSec int                           `yaml:"heartbeat_timeout_sec" json:"heartbeat_timeout_sec"`
	TLSCertPath         string                        `yaml:"tls_cert_path" json:"tls_cert_path"`
	TLSKeyPath          string                        `yaml:"tls_key_path" json:"tls_key_path"`
	AutoTLS             bool                          `yaml:"auto_tls" json:"auto_tls"`
	AllowInsecureWS     bool                          `yaml:"allow_insecure_ws" json:"allow_insecure_ws"`
	NodeCloudBindings   map[string]CloudBindingConfig `yaml:"node_cloud_bindings,omitempty" json:"node_cloud_bindings,omitempty"`
}

// SecurityConfig defines guardrails, canary paths, deadman timers, and log watches.
type SecurityConfig struct {
	OwnerSSHFingerprints []string `yaml:"owner_ssh_fingerprints" json:"owner_ssh_fingerprints"`
	AutoFreezeEnabled    bool     `yaml:"auto_freeze_enabled" json:"auto_freeze_enabled"`
	CanaryPaths          []string `yaml:"canary_paths" json:"canary_paths"`
	DeadmanMinutes       int      `yaml:"deadman_minutes" json:"deadman_minutes"`
	TrustTTLDays         int      `yaml:"trust_ttl_days" json:"trust_ttl_days"`
	WatchLogPaths        []string `yaml:"watch_log_paths" json:"watch_log_paths"`
}

// CloudConfig configures out-of-band cloud provider kill/firewall/snapshot controls.
type CloudConfig struct {
	Provider               string            `yaml:"provider" json:"provider"`
	APIToken               string            `yaml:"api_token" json:"api_token"`
	Endpoint               string            `yaml:"endpoint" json:"endpoint"`
	InstanceID             string            `yaml:"instance_id" json:"instance_id"`
	FirewallID             string            `yaml:"firewall_id" json:"firewall_id"`
	FirewallScopedOverride bool              `yaml:"firewall_scoped_override" json:"firewall_scoped_override"`
	WebhookURL             string            `yaml:"webhook_url" json:"webhook_url"`
	WebhookSecret          string            `yaml:"webhook_secret,omitempty" json:"webhook_secret,omitempty"`
	WebhookHeaders         map[string]string `yaml:"webhook_headers" json:"webhook_headers"`
}

// AlertingConfig configures optional outbound alert webhook delivery.
type AlertingConfig struct {
	AlertWebhookURL    string `yaml:"alert_webhook_url,omitempty" json:"alert_webhook_url,omitempty"`
	AlertWebhookSecret string `yaml:"alert_webhook_secret,omitempty" json:"alert_webhook_secret,omitempty"`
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
		Database: DatabaseConfig{
			Host:                   "127.0.0.1",
			Port:                   5432,
			User:                   "vigil",
			Name:                   "vigil",
			MaxConns:               10,
			RetentionMetricsDays:   14,
			RetentionStepsDays:     30,
			RetentionUsageDays:     90,
			RetentionIncidentsDays: 90,
		},
		Provider: ProviderConfig{
			Preset:         "openrouter",
			DailyBudgetUSD: 2.0,
		},
		Telegram: TelegramConfig{
			DigestHourUTC: 8,
			Lang:          "en",
		},
		Web: WebConfig{
			Listen: "127.0.0.1:9090",
			Theme:  "dark",
		},
		Hub: HubConfig{
			Listen:              "0.0.0.0:8443",
			HeartbeatTimeoutSec: 60,
			AutoTLS:             true,
			AllowInsecureWS:     false,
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

func isLoopbackBaseURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.TrimSuffix(strings.TrimSpace(strings.Trim(strings.ToLower(u.Hostname()), "[]")), ".")
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// ApplyPreset updates Provider settings from a named preset (openrouter, deepseek,
// opencode, ollama, vllm, lmstudio, local, custom). Unknown presets return an error.
func (c *Config) ApplyPreset(preset string) error {
	name := strings.ToLower(strings.TrimSpace(preset))
	def, ok := Presets[name]
	if !ok {
		return fmt.Errorf("unknown provider preset %q", preset)
	}
	c.Provider.Preset = name
	if name == "custom" {
		if isLoopbackBaseURL(c.Provider.BaseURL) {
			openrouterDef := Presets["openrouter"]
			if c.Provider.InputCostPerM == openrouterDef.InputCostPerM &&
				c.Provider.OutputCostPerM == openrouterDef.OutputCostPerM &&
				c.Provider.CachedInputCostPerM == openrouterDef.CachedInputCostPerM {
				c.Provider.InputCostPerM = 0
				c.Provider.OutputCostPerM = 0
				c.Provider.CachedInputCostPerM = 0
			}
		}
		return nil
	}
	c.Provider.BaseURL = def.BaseURL
	c.Provider.Model = def.Model
	c.Provider.InputCostPerM = def.InputCostPerM
	c.Provider.OutputCostPerM = def.OutputCostPerM
	c.Provider.CachedInputCostPerM = def.CachedInputCostPerM
	return nil
}

// ApplyEnvOverrides applies supported VIGIL_* (and DATABASE_URL) environment variables onto the config.
func (c *Config) ApplyEnvOverrides() {
	if v := os.Getenv("VIGIL_DATABASE_URL"); v != "" {
		if !c.env.hasDatabaseDSN {
			c.env.hasDatabaseDSN = true
			c.env.origDatabaseDSN = c.Database.DSN
		}
		c.Database.DSN = v
		c.env.appliedDatabaseDSN = v
	} else if v := os.Getenv("DATABASE_URL"); v != "" {
		if !c.env.hasDatabaseDSN {
			c.env.hasDatabaseDSN = true
			c.env.origDatabaseDSN = c.Database.DSN
		}
		c.Database.DSN = v
		c.env.appliedDatabaseDSN = v
	}
	if v := os.Getenv("VIGIL_API_KEY"); v != "" {
		if !c.env.hasProviderAPIKey {
			c.env.hasProviderAPIKey = true
			c.env.origProviderAPIKey = c.Provider.APIKey
		}
		c.Provider.APIKey = v
		c.env.appliedProviderKey = v
	}
	if v := os.Getenv("VIGIL_FALLBACK_API_KEY"); v != "" {
		if !c.env.hasFallbackAPIKey {
			c.env.hasFallbackAPIKey = true
			c.env.origFallbackAPIKey = c.Provider.FallbackAPIKey
		}
		c.Provider.FallbackAPIKey = v
		c.env.appliedFallbackKey = v
	}
	if v := os.Getenv("VIGIL_TG_TOKEN"); v != "" {
		if !c.env.hasTelegramBotToken {
			c.env.hasTelegramBotToken = true
			c.env.origTelegramToken = c.Telegram.BotToken
		}
		c.Telegram.BotToken = v
		c.env.appliedTelegramTok = v
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("VIGIL_LANG"))); v == "en" || v == "ru" {
		c.Telegram.Lang = v
	}
	if v := os.Getenv("VIGIL_WEB_TOKEN"); v != "" {
		if !c.env.hasWebAuthToken {
			c.env.hasWebAuthToken = true
			c.env.origWebAuthToken = c.Web.AuthToken
		}
		c.Web.AuthToken = v
		c.env.appliedWebAuthToken = v
	}
	if v := os.Getenv("VIGIL_CLOUD_TOKEN"); v != "" {
		if !c.env.hasCloudAPIToken {
			c.env.hasCloudAPIToken = true
			c.env.origCloudAPIToken = c.Cloud.APIToken
		}
		c.Cloud.APIToken = v
		c.env.appliedCloudToken = v
	}
	if v := os.Getenv("VIGIL_WEBHOOK_SECRET"); v != "" {
		if !c.env.hasCloudWebhookSecret {
			c.env.hasCloudWebhookSecret = true
			c.env.origCloudWebhookSec = c.Cloud.WebhookSecret
		}
		c.Cloud.WebhookSecret = v
		c.env.appliedCloudWebSec = v
	}
	if v := os.Getenv("VIGIL_ALERT_WEBHOOK_SECRET"); v != "" {
		if !c.env.hasAlertWebhookSecret {
			c.env.hasAlertWebhookSecret = true
			c.env.origAlertWebhookSec = c.Alerting.AlertWebhookSecret
		}
		c.Alerting.AlertWebhookSecret = v
		c.env.appliedAlertWebSec = v
	}
}

func (c *Config) sanitizedForSave() Config {
	cp := *c
	if c.env.hasDatabaseDSN && cp.Database.DSN == c.env.appliedDatabaseDSN {
		cp.Database.DSN = c.env.origDatabaseDSN
	}
	if c.env.hasProviderAPIKey && cp.Provider.APIKey == c.env.appliedProviderKey {
		cp.Provider.APIKey = c.env.origProviderAPIKey
	}
	if c.env.hasFallbackAPIKey && cp.Provider.FallbackAPIKey == c.env.appliedFallbackKey {
		cp.Provider.FallbackAPIKey = c.env.origFallbackAPIKey
	}
	if c.env.hasTelegramBotToken && cp.Telegram.BotToken == c.env.appliedTelegramTok {
		cp.Telegram.BotToken = c.env.origTelegramToken
	}
	if c.env.hasWebAuthToken && cp.Web.AuthToken == c.env.appliedWebAuthToken {
		cp.Web.AuthToken = c.env.origWebAuthToken
	}
	if c.env.hasCloudAPIToken && cp.Cloud.APIToken == c.env.appliedCloudToken {
		cp.Cloud.APIToken = c.env.origCloudAPIToken
	}
	if c.env.hasCloudWebhookSecret && cp.Cloud.WebhookSecret == c.env.appliedCloudWebSec {
		cp.Cloud.WebhookSecret = c.env.origCloudWebhookSec
	}
	if c.env.hasAlertWebhookSecret && cp.Alerting.AlertWebhookSecret == c.env.appliedAlertWebSec {
		cp.Alerting.AlertWebhookSecret = c.env.origAlertWebhookSec
	}
	return cp
}

// Load reads YAML configuration from path on top of DefaultConfig defaults,
// then applies preset defaults if BaseURL/Model are empty and VIGIL_* env overrides.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	// Track explicitly configured provider fields before unmarshaling so preset
	// URLs, models, and pricing (including $0 local presets and loopback custom
	// endpoints) override DefaultConfig's OpenRouter defaults cleanly.
	explicitPreset := struct {
		Provider struct {
			Preset              string   `yaml:"preset"`
			BaseURL             string   `yaml:"base_url"`
			Model               string   `yaml:"model"`
			InputCostPerM       *float64 `yaml:"input_cost_per_m"`
			OutputCostPerM      *float64 `yaml:"output_cost_per_m"`
			CachedInputCostPerM *float64 `yaml:"cached_input_cost_per_m"`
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
			if explicitPreset.Provider.InputCostPerM == nil {
				cfg.Provider.InputCostPerM = def.InputCostPerM
			}
			if explicitPreset.Provider.OutputCostPerM == nil {
				cfg.Provider.OutputCostPerM = def.OutputCostPerM
			}
			if explicitPreset.Provider.CachedInputCostPerM == nil {
				cfg.Provider.CachedInputCostPerM = def.CachedInputCostPerM
			}
		} else if preset == "custom" && isLoopbackBaseURL(cfg.Provider.BaseURL) {
			if explicitPreset.Provider.InputCostPerM == nil {
				cfg.Provider.InputCostPerM = 0
			}
			if explicitPreset.Provider.OutputCostPerM == nil {
				cfg.Provider.OutputCostPerM = 0
			}
			if explicitPreset.Provider.CachedInputCostPerM == nil {
				cfg.Provider.CachedInputCostPerM = 0
			}
		}
		cfg.Provider.Preset = preset
	} else if explicitBaseURL := strings.TrimSpace(explicitPreset.Provider.BaseURL); explicitBaseURL != "" {
		if isLoopbackBaseURL(cfg.Provider.BaseURL) {
			cfg.Provider.Preset = "local"
			if explicitPreset.Provider.InputCostPerM == nil {
				cfg.Provider.InputCostPerM = 0
			}
			if explicitPreset.Provider.OutputCostPerM == nil {
				cfg.Provider.OutputCostPerM = 0
			}
			if explicitPreset.Provider.CachedInputCostPerM == nil {
				cfg.Provider.CachedInputCostPerM = 0
			}
		} else if !strings.Contains(strings.ToLower(explicitBaseURL), "openrouter.ai") {
			cfg.Provider.Preset = "custom"
		}
	}
	if cfg.Provider.Tier2Preset != "" {
		t2p := strings.ToLower(strings.TrimSpace(cfg.Provider.Tier2Preset))
		if def, ok := Presets[t2p]; ok && t2p != "custom" {
			if cfg.Provider.Tier2BaseURL == "" {
				cfg.Provider.Tier2BaseURL = def.BaseURL
			}
			if cfg.Provider.Tier2Model == "" {
				cfg.Provider.Tier2Model = def.Model
			}
		}
		cfg.Provider.Tier2Preset = t2p
	}
	if cfg.Provider.FallbackPreset != "" {
		fp := strings.ToLower(strings.TrimSpace(cfg.Provider.FallbackPreset))
		if def, ok := Presets[fp]; ok && fp != "custom" {
			if cfg.Provider.FallbackBaseURL == "" {
				cfg.Provider.FallbackBaseURL = def.BaseURL
			}
			if cfg.Provider.FallbackModel == "" {
				cfg.Provider.FallbackModel = def.Model
			}
		}
		cfg.Provider.FallbackPreset = fp
	}
	cfg.Telegram.Lang = NormalizeLang(cfg.Telegram.Lang)

	cfg.ApplyEnvOverrides()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, nil
}

// Validate checks configuration values for structural correctness, including
// IP/CIDR syntax for web.trusted_proxies.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	for i, raw := range c.Web.TrustedProxies {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return fmt.Errorf("web.trusted_proxies[%d]: empty IP or CIDR entry", i)
		}
		if strings.Contains(entry, "/") {
			if _, err := netip.ParsePrefix(entry); err != nil {
				return fmt.Errorf("web.trusted_proxies[%d] %q: invalid CIDR prefix: %w", i, raw, err)
			}
			continue
		}
		if _, err := netip.ParseAddr(entry); err != nil {
			return fmt.Errorf("web.trusted_proxies[%d] %q: invalid IP address: %w", i, raw, err)
		}
	}
	return nil
}

// Save writes cfg atomically as YAML to path with 0600 permissions,
// omitting secret values that were injected purely via environment overrides.
func (c *Config) Save(path string) error {
	toSave := c.sanitizedForSave()
	data, err := yaml.Marshal(&toSave)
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
