// Package config loads, applies presets, overrides from environment,
// and atomically persists vigil YAML configuration.
package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
		InputCostPerM:       0.45,
		OutputCostPerM:      1.80,
		CachedInputCostPerM: 0.045,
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
	Policy    PolicyConfig    `yaml:"policy,omitempty" json:"policy,omitempty"`
	Cloud     CloudConfig     `yaml:"cloud" json:"cloud"`
	Alerting  AlertingConfig  `yaml:"alerting,omitempty" json:"alerting,omitempty"`
	Intervals IntervalsConfig `yaml:"intervals" json:"intervals"`

	env envOverrides `yaml:"-" json:"-"`
}

type envOverrides struct {
	hasDatabaseDriver     bool
	origDatabaseDriver    string
	appliedDatabaseDriver string
	hasDatabasePath       bool
	origDatabasePath      string
	appliedDatabasePath   string
	hasDatabaseDSN        bool
	origDatabaseDSN       string
	appliedDatabaseDSN    string
	hasDatabasePassword   bool
	origDatabasePassword  string
	appliedDatabasePass   string
	hasProviderAPIKey     bool
	origProviderAPIKey    string
	appliedProviderKey    string
	hasTier2APIKey        bool
	origTier2APIKey       string
	appliedTier2Key       string
	hasFallbackAPIKey     bool
	origFallbackAPIKey    string
	appliedFallbackKey    string
	hasTelegramBotToken   bool
	origTelegramToken     string
	appliedTelegramTok    string
	hasWebListen          bool
	origWebListen         string
	appliedWebListen      string
	hasWebAuthToken       bool
	origWebAuthToken      string
	appliedWebAuthToken   string
	hasRole               bool
	origRole              core.Role
	appliedRole           core.Role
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

// DatabaseConfig configures SQLite or PostgreSQL connectivity, pooling, and retention.
type DatabaseConfig struct {
	Driver                 string `yaml:"driver,omitempty" json:"driver,omitempty"`
	Path                   string `yaml:"path,omitempty" json:"path,omitempty"`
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

func normalizeDBDriver(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "sqlite", "sqlite3":
		return "sqlite", nil
	case "postgres", "postgresql", "pg":
		return "postgres", nil
	default:
		return "", fmt.Errorf("database.driver %q: unsupported driver (expected sqlite or postgres)", raw)
	}
}

func hasExplicitPostgresConfig(d DatabaseConfig) bool {
	if strings.TrimSpace(d.DSN) != "" || d.Password != "" || strings.TrimSpace(d.SSLMode) != "" {
		return true
	}
	if host := strings.TrimSpace(d.Host); host != "" && host != "127.0.0.1" {
		return true
	}
	if d.Port != 0 && d.Port != 5432 {
		return true
	}
	if user := strings.TrimSpace(d.User); user != "" && user != "vigil" {
		return true
	}
	if name := strings.TrimSpace(d.Name); name != "" && name != "vigil" {
		return true
	}
	return false
}

// EffectiveDBDriver resolves the active storage backend ("sqlite", "postgres",
// or "" for DB-free node role):
//  1. Explicit Database.Driver (normalized: sqlite/sqlite3 -> "sqlite", postgres/postgresql/pg -> "postgres")
//  2. Explicit PostgreSQL fields (DSN, Password, SSLMode, or non-default Host/Port/User/Name) -> "postgres"
//  3. Role default: solo/empty -> "sqlite", hub -> "postgres", node -> ""
func (c *Config) EffectiveDBDriver() string {
	if c == nil {
		return ""
	}
	if raw := strings.TrimSpace(c.Database.Driver); raw != "" {
		if norm, err := normalizeDBDriver(raw); err == nil {
			return norm
		}
		return strings.ToLower(raw)
	}
	if hasExplicitPostgresConfig(c.Database) {
		return "postgres"
	}
	switch c.Role {
	case core.RoleHub:
		return "postgres"
	case core.RoleNode:
		return ""
	default:
		return "sqlite"
	}
}

// EffectiveDBPath returns the resolved SQLite database file path, defaulting to
// filepath.Join(c.DataDir, "vigil.db") when Database.Path is unset.
func (c *Config) EffectiveDBPath() string {
	if c == nil {
		return ""
	}
	if p := strings.TrimSpace(c.Database.Path); p != "" {
		return p
	}
	dataDir := strings.TrimSpace(c.DataDir)
	if dataDir == "" {
		dataDir = "/var/lib/vigil"
	}
	return filepath.Join(dataDir, "vigil.db")
}

// EffectiveDBTarget returns the store target string ("sqlite:<path>" for SQLite,
// EffectiveDSN() for PostgreSQL, or "" when no database is used).
func (c *Config) EffectiveDBTarget() string {
	if c == nil {
		return ""
	}
	switch c.EffectiveDBDriver() {
	case "sqlite":
		return "sqlite:" + c.EffectiveDBPath()
	case "postgres":
		return c.Database.EffectiveDSN()
	default:
		return ""
	}
}

// DisplayDBTarget returns a safe, redacted display string for logs and CLI output
// (the SQLite file path or PostgreSQL RedactedDSN).
func (c *Config) DisplayDBTarget() string {
	if c == nil {
		return ""
	}
	switch c.EffectiveDBDriver() {
	case "sqlite":
		return c.EffectiveDBPath()
	case "postgres":
		return c.Database.RedactedDSN()
	default:
		return ""
	}
}

// EffectiveDBMaxConns returns the effective DB connection pool size.
// For the hub role it defaults to 25 when MaxConns is unset or left at the
// solo default of 10, while honoring any explicitly customized value.
func (c *Config) EffectiveDBMaxConns() int {
	if c == nil {
		return 10
	}
	if c.Role == core.RoleHub {
		if c.Database.MaxConns <= 0 || c.Database.MaxConns == 10 {
			return 25
		}
		return c.Database.MaxConns
	}
	if c.Database.MaxConns <= 0 {
		return 10
	}
	return c.Database.MaxConns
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

var (
	rePGURI          = regexp.MustCompile(`(?i)^postgres(?:ql)?://`)
	rePGURIUserPass  = regexp.MustCompile(`(?i)^(postgres(?:ql)?://[^/?#@\r\n]+:)([^/?#\r\n]*)(@)`)
	rePGURIQueryPass = regexp.MustCompile(`(?i)([?&](?:ssl)?password=)([^&#\r\n]*)`)
	reRawQueryPass   = regexp.MustCompile(`(?i)(^|[&;])((?:ssl)?password=)([^&#;\r\n]*)`)
)

func isDSNPasswordKey(key string) bool {
	return strings.EqualFold(key, "password") || strings.EqualFold(key, "sslpassword")
}

// RedactedDSN returns EffectiveDSN with any password or sslpassword replaced by "***".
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
			q, qErr := url.ParseQuery(u.RawQuery)
			if qErr != nil {
				// Fallback when RawQuery contains invalid percent-escapes that
				// url.ParseQuery drops; redact password=/sslpassword= directly on RawQuery.
				newRawQuery := reRawQueryPass.ReplaceAllString(u.RawQuery, "${1}${2}"+placeholder)
				if newRawQuery != u.RawQuery {
					u.RawQuery = newRawQuery
					redacted = true
				}
			} else {
				queryModified := false
				for k := range q {
					if isDSNPasswordKey(k) {
						q.Set(k, placeholder)
						queryModified = true
						redacted = true
					}
				}
				if queryModified {
					u.RawQuery = q.Encode()
				}
			}
		}
		if redacted {
			return strings.ReplaceAll(u.String(), placeholder, "***")
		}
		return u.String()
	}
	if rePGURI.MatchString(strings.TrimSpace(raw)) {
		out := rePGURIUserPass.ReplaceAllString(raw, "${1}***${3}")
		out = rePGURIQueryPass.ReplaceAllString(out, "${1}***")
		return out
	}
	return redactLibpqDSN(raw)
}

func dsnHasPassword(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		if u.User != nil {
			if pass, hasPass := u.User.Password(); hasPass && pass != "" {
				return true
			}
		}
		if u.RawQuery != "" {
			q, qErr := url.ParseQuery(u.RawQuery)
			for k, vals := range q {
				if isDSNPasswordKey(k) {
					for _, v := range vals {
						if strings.TrimSpace(v) != "" {
							return true
						}
					}
				}
			}
			if qErr != nil {
				for _, m := range reRawQueryPass.FindAllStringSubmatch(u.RawQuery, -1) {
					if len(m) >= 4 && strings.TrimSpace(m[3]) != "" {
						return true
					}
				}
			}
		}
		return false
	}
	if rePGURI.MatchString(s) {
		if m := rePGURIUserPass.FindStringSubmatch(s); len(m) >= 3 && m[2] != "" {
			return true
		}
		for _, m := range rePGURIQueryPass.FindAllStringSubmatch(s, -1) {
			if len(m) >= 3 && strings.TrimSpace(m[2]) != "" {
				return true
			}
		}
		return false
	}
	return libpqDSNHasPassword(s)
}

func libpqDSNHasPassword(raw string) bool {
	n := len(raw)
	i := 0
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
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
			continue
		}
		i = j + 1
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		var val string
		if i < n && (raw[i] == '\'' || raw[i] == '"') {
			quote := raw[i]
			i++
			valStart := i
			for i < n {
				if raw[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if raw[i] == quote {
					val = raw[valStart:i]
					i++
					break
				}
				i++
			}
		} else {
			valStart := i
			for i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' {
				if raw[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			val = raw[valStart:i]
		}
		if isDSNPasswordKey(key) && val != "" {
			return true
		}
	}
	return false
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

		if isDSNPasswordKey(key) {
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
	AIMode                   string  `yaml:"ai_mode,omitempty" json:"ai_mode,omitempty"`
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

// NormalizeAIMode validates and canonicalizes an AI coverage mode ("eco",
// "balanced", or "deep"), returning ("", false) when unrecognized.
func NormalizeAIMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case core.AIModeEco:
		return core.AIModeEco, true
	case core.AIModeBalanced:
		return core.AIModeBalanced, true
	case core.AIModeDeep:
		return core.AIModeDeep, true
	default:
		return "", false
	}
}

// EffectiveAIMode returns the configured AI coverage & depth mode, defaulting to
// "balanced" when unset or unrecognized.
func (p ProviderConfig) EffectiveAIMode() string {
	if norm, ok := NormalizeAIMode(p.AIMode); ok {
		return norm
	}
	return core.AIModeBalanced
}

// TelegramConfig configures Telegram bot alerting and operator access control.
type TelegramConfig struct {
	BotToken        string  `yaml:"bot_token" json:"bot_token"`
	AllowedChatIDs  []int64 `yaml:"allowed_chat_ids" json:"allowed_chat_ids"`
	AllowedUserIDs  []int64 `yaml:"allowed_user_ids,omitempty" json:"allowed_user_ids,omitempty"`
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

// PolicyConfig configures automated containment policies (always bounded by PolicyGuard invariants).
type PolicyConfig struct {
	AutoBanSSHBrute *bool `yaml:"auto_ban_ssh_brute,omitempty" json:"auto_ban_ssh_brute,omitempty"`
	AutonomousMode  bool  `yaml:"autonomous_mode,omitempty" json:"autonomous_mode,omitempty"`
}

// AutonomousModeEnabled reports whether opt-in Autonomous Sentinel Mode is active.
// Defaults to false so operator approval is required unless explicitly toggled ON.
func (p PolicyConfig) AutonomousModeEnabled() bool {
	return p.AutonomousMode
}

// AutoBanSSHBruteEnabled reports whether automatic IP banning for confirmed SSH
// brute-force attacks is enabled. Defaults to true when AutoBanSSHBrute is nil
// so existing configs get safe auto-ban out-of-the-box and users can opt out
// via policy.auto_ban_ssh_brute: false.
func (p PolicyConfig) AutoBanSSHBruteEnabled() bool {
	if p.AutoBanSSHBrute == nil {
		return true
	}
	return *p.AutoBanSSHBrute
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
	TLSCAFile              string            `yaml:"tls_ca_file,omitempty" json:"tls_ca_file,omitempty"`
	TLSCertFP              string            `yaml:"tls_cert_fp,omitempty" json:"tls_cert_fp,omitempty"`
	HTTPTimeoutSec         int               `yaml:"http_timeout_sec,omitempty" json:"http_timeout_sec,omitempty"`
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
			AIMode:         core.AIModeBalanced,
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

func isOpenRouterURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	host := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(u.Hostname())), ".")
	return host == "openrouter.ai" || strings.HasSuffix(host, ".openrouter.ai")
}

// ApplyPreset updates Provider settings from a named preset (openrouter, deepseek,
// opencode, ollama, vllm, lmstudio, local, custom). Unknown presets return an error.
func (c *Config) ApplyPreset(preset string) error {
	name := strings.ToLower(strings.TrimSpace(preset))
	def, ok := Presets[name]
	if !ok {
		return fmt.Errorf("unknown provider preset %q", preset)
	}
	prevPreset := strings.ToLower(strings.TrimSpace(c.Provider.Preset))
	c.Provider.Preset = name
	if name == "custom" {
		// Clear inherited built-in preset rates (such as DefaultConfig's OpenRouter
		// flash pricing) so llm.Router maps custom+{0,0,0} to defaultPricingForModel
		// instead of under-billing at the previous preset's rates.
		if prevDef, hasPrev := Presets[prevPreset]; hasPrev && prevPreset != "custom" {
			if c.Provider.InputCostPerM == prevDef.InputCostPerM &&
				c.Provider.OutputCostPerM == prevDef.OutputCostPerM &&
				c.Provider.CachedInputCostPerM == prevDef.CachedInputCostPerM {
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
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("VIGIL_ROLE"))); v != "" {
		if !c.env.hasRole {
			c.env.hasRole = true
			c.env.origRole = c.Role
		}
		c.Role = core.Role(v)
		c.env.appliedRole = core.Role(v)
	}
	if v := strings.TrimSpace(os.Getenv("VIGIL_DB_DRIVER")); v != "" {
		if !c.env.hasDatabaseDriver {
			c.env.hasDatabaseDriver = true
			c.env.origDatabaseDriver = c.Database.Driver
		}
		c.Database.Driver = v
		c.env.appliedDatabaseDriver = v
	}
	if v := strings.TrimSpace(os.Getenv("VIGIL_DB_PATH")); v != "" {
		if !c.env.hasDatabasePath {
			c.env.hasDatabasePath = true
			c.env.origDatabasePath = c.Database.Path
		}
		c.Database.Path = v
		c.env.appliedDatabasePath = v
	}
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
	} else if host := strings.TrimSpace(os.Getenv("VIGIL_DATABASE_HOST")); host != "" {
		host = strings.Trim(host, "[]")
		port := strings.TrimSpace(os.Getenv("VIGIL_DATABASE_PORT"))
		if port == "" {
			port = "5432"
		}
		user := strings.TrimSpace(os.Getenv("VIGIL_DATABASE_USER"))
		if user == "" {
			user = "vigil"
		}
		pass := os.Getenv("VIGIL_DATABASE_PASSWORD")
		if pass == "" {
			pass = os.Getenv("VIGIL_DB_PASSWORD")
		}
		dbName := strings.TrimSpace(os.Getenv("VIGIL_DATABASE_NAME"))
		if dbName == "" {
			dbName = "vigil"
		}
		sslmode := strings.TrimSpace(os.Getenv("VIGIL_DATABASE_SSLMODE"))
		if sslmode == "" {
			sslmode = "prefer"
		}
		q := url.Values{}
		q.Set("sslmode", sslmode)
		u := url.URL{
			Scheme:   "postgres",
			Host:     net.JoinHostPort(host, port),
			Path:     "/" + strings.TrimPrefix(dbName, "/"),
			RawQuery: q.Encode(),
		}
		if pass != "" {
			u.User = url.UserPassword(user, pass)
		} else {
			u.User = url.User(user)
		}
		dsn := u.String()
		if !c.env.hasDatabaseDSN {
			c.env.hasDatabaseDSN = true
			c.env.origDatabaseDSN = c.Database.DSN
		}
		c.Database.DSN = dsn
		c.env.appliedDatabaseDSN = dsn
		if !c.env.hasDatabaseDriver {
			c.env.hasDatabaseDriver = true
			c.env.origDatabaseDriver = c.Database.Driver
		}
		c.Database.Driver = "postgres"
		c.env.appliedDatabaseDriver = "postgres"
	}
	if v := os.Getenv("VIGIL_DB_PASSWORD"); v != "" {
		if !c.env.hasDatabasePassword {
			c.env.hasDatabasePassword = true
			c.env.origDatabasePassword = c.Database.Password
		}
		c.Database.Password = v
		c.env.appliedDatabasePass = v
	}
	if v := os.Getenv("VIGIL_API_KEY"); v != "" {
		if !c.env.hasProviderAPIKey {
			c.env.hasProviderAPIKey = true
			c.env.origProviderAPIKey = c.Provider.APIKey
		}
		c.Provider.APIKey = v
		c.env.appliedProviderKey = v
	}
	if v := os.Getenv("VIGIL_TIER2_API_KEY"); v != "" {
		if !c.env.hasTier2APIKey {
			c.env.hasTier2APIKey = true
			c.env.origTier2APIKey = c.Provider.Tier2APIKey
		}
		c.Provider.Tier2APIKey = v
		c.env.appliedTier2Key = v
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
	if v := strings.TrimSpace(os.Getenv("VIGIL_WEB_LISTEN")); v != "" {
		if !c.env.hasWebListen {
			c.env.hasWebListen = true
			c.env.origWebListen = c.Web.Listen
		}
		c.Web.Listen = v
		c.env.appliedWebListen = v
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
	if c.env.hasRole && cp.Role == c.env.appliedRole {
		cp.Role = c.env.origRole
	}
	if c.env.hasDatabaseDriver && cp.Database.Driver == c.env.appliedDatabaseDriver {
		cp.Database.Driver = c.env.origDatabaseDriver
	}
	if c.env.hasDatabasePath && cp.Database.Path == c.env.appliedDatabasePath {
		cp.Database.Path = c.env.origDatabasePath
	}
	if c.env.hasDatabaseDSN && cp.Database.DSN == c.env.appliedDatabaseDSN {
		cp.Database.DSN = c.env.origDatabaseDSN
	}
	if c.env.hasDatabasePassword && cp.Database.Password == c.env.appliedDatabasePass {
		cp.Database.Password = c.env.origDatabasePassword
	}
	if c.env.hasProviderAPIKey && cp.Provider.APIKey == c.env.appliedProviderKey {
		cp.Provider.APIKey = c.env.origProviderAPIKey
	}
	if c.env.hasTier2APIKey && cp.Provider.Tier2APIKey == c.env.appliedTier2Key {
		cp.Provider.Tier2APIKey = c.env.origTier2APIKey
	}
	if c.env.hasFallbackAPIKey && cp.Provider.FallbackAPIKey == c.env.appliedFallbackKey {
		cp.Provider.FallbackAPIKey = c.env.origFallbackAPIKey
	}
	if c.env.hasTelegramBotToken && cp.Telegram.BotToken == c.env.appliedTelegramTok {
		cp.Telegram.BotToken = c.env.origTelegramToken
	}
	if c.env.hasWebListen && cp.Web.Listen == c.env.appliedWebListen {
		cp.Web.Listen = c.env.origWebListen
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
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	// Track explicitly configured provider fields after strict decode succeeds so
	// preset URLs, models, and pricing override DefaultConfig's OpenRouter defaults
	// cleanly without failing on known non-provider top-level fields.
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

	if preset := strings.ToLower(strings.TrimSpace(explicitPreset.Provider.Preset)); preset != "" {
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
		} else if preset == "custom" {
			// Clear DefaultConfig's OpenRouter flash prices when omitted so
			// llm.Router's tier1PricingFor maps custom+{0,0,0} to non-zero
			// defaultPricingForModel(cfg.Model) instead of under-billing at flash rates.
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
	} else if explicitBaseURL := strings.TrimSpace(explicitPreset.Provider.BaseURL); explicitBaseURL != "" && !isOpenRouterURL(explicitBaseURL) {
		// Never auto-rewrite loopback base_url to Preset="local": a paid proxy
		// (e.g. LiteLLM on 127.0.0.1:8080) must load as "custom" with omitted
		// costs zeroed only to avoid inheriting OpenRouter flash rates, allowing
		// llm.Router's tier1PricingFor to apply defaultPricingForModel(cfg.Model).
		cfg.Provider.Preset = "custom"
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

var (
	reCloudNumericID    = regexp.MustCompile(`^[0-9]+$`)
	reProxmoxNodeName   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	reWebhookInstanceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)
)

// ValidateCloudInstanceID validates provider-specific cloud instance identifier
// syntax for CLI, Web API, and config validation:
//   - hetzner: positive integer server ID
//   - proxmox: "<node>/(qemu|lxc)/<positive-vmid>"
//   - webhook: non-empty safe identifier (1..128 chars, no whitespace or "..")
func ValidateCloudInstanceID(provider, instanceID string) error {
	prov := strings.ToLower(strings.TrimSpace(provider))
	id := strings.TrimSpace(instanceID)
	switch prov {
	case "hetzner":
		if !reCloudNumericID.MatchString(id) {
			return fmt.Errorf("hetzner instance_id %q: must be a positive numeric server ID", instanceID)
		}
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil || n == 0 {
			return fmt.Errorf("hetzner instance_id %q: must be a positive numeric server ID", instanceID)
		}
		return nil
	case "proxmox":
		parts := strings.Split(id, "/")
		if len(parts) != 3 {
			return fmt.Errorf("proxmox instance_id %q: expected <node>/(qemu|lxc)/<vmid>", instanceID)
		}
		nodeName, kind, vmid := parts[0], parts[1], parts[2]
		if nodeName == "" || nodeName == "." || nodeName == ".." || !reProxmoxNodeName.MatchString(nodeName) {
			return fmt.Errorf("proxmox instance_id %q: invalid node name %q", instanceID, nodeName)
		}
		if kind != "qemu" && kind != "lxc" {
			return fmt.Errorf("proxmox instance_id %q: invalid guest kind %q (expected qemu or lxc)", instanceID, kind)
		}
		if !reCloudNumericID.MatchString(vmid) {
			return fmt.Errorf("proxmox instance_id %q: invalid numeric vmid %q", instanceID, vmid)
		}
		n, err := strconv.ParseUint(vmid, 10, 64)
		if err != nil || n == 0 {
			return fmt.Errorf("proxmox instance_id %q: vmid must be positive", instanceID)
		}
		return nil
	case "webhook":
		if id == "" || strings.Contains(id, "..") || !reWebhookInstanceID.MatchString(id) {
			return fmt.Errorf("webhook instance_id %q: must be a non-empty safe identifier", instanceID)
		}
		return nil
	default:
		return fmt.Errorf("unsupported cloud provider %q (expected hetzner, proxmox, or webhook)", provider)
	}
}

func validateCloudURL(field, raw string, strictEndpoint bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s: URL must not be whitespace-only", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return fmt.Errorf("%s %q: invalid URL: %w", field, raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("%s %q: unsupported scheme %q (expected https)", field, raw, u.Scheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("%s %q: missing host", field, raw)
	}
	if scheme == "http" && !isLoopbackBaseURL(trimmed) {
		return fmt.Errorf("%s %q: non-loopback URL must use https://", field, raw)
	}
	if strictEndpoint {
		if u.User != nil {
			return fmt.Errorf("%s: URL must not contain embedded userinfo", field)
		}
		if u.RawQuery != "" || u.ForceQuery {
			return fmt.Errorf("%s: URL must not contain query parameters", field)
		}
		if u.Fragment != "" || strings.Contains(trimmed, "#") {
			return fmt.Errorf("%s: URL must not contain a fragment", field)
		}
	}
	return nil
}

func validateHTTPURLNoUserinfo(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s: URL must not be whitespace-only", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return fmt.Errorf("%s %q: invalid URL: %w", field, raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("%s %q: unsupported scheme %q (expected https)", field, raw, u.Scheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("%s %q: missing host", field, raw)
	}
	if scheme == "http" && !isLoopbackBaseURL(trimmed) {
		return fmt.Errorf("%s %q: non-loopback URL must use https://", field, raw)
	}
	if u.User != nil {
		return fmt.Errorf("%s: URL must not contain embedded userinfo", field)
	}
	return nil
}

func validateNonNegativeFinite(field string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return fmt.Errorf("%s: must be a finite non-negative number", field)
	}
	return nil
}

func validateTLSCAFile(field, raw string) error {
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s: path contains invalid control characters", field)
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s: path must not be whitespace-only", field)
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("%s %q: path must not contain parent directory traversal", field, raw)
		}
	}
	return nil
}

func validateCertFingerprintSHA256(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s: fingerprint must not be whitespace-only", field)
	}
	lower := strings.ToLower(trimmed)
	lower = strings.TrimPrefix(lower, "sha256:")
	lower = strings.ReplaceAll(lower, ":", "")
	if len(lower) != 64 {
		return fmt.Errorf("%s: invalid SHA-256 fingerprint length (%d hex chars, want 64)", field, len(lower))
	}
	if _, err := hex.DecodeString(lower); err != nil {
		return fmt.Errorf("%s: invalid SHA-256 hex fingerprint: %w", field, err)
	}
	return nil
}

// Validate checks configuration values for structural correctness, including
// role, database driver, provider URLs/budgets/costs, alerting webhook URL,
// web.trusted_proxies, cloud settings, and hub cloud bindings.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	switch c.Role {
	case "", core.RoleSolo, core.RoleHub, core.RoleNode:
	default:
		return fmt.Errorf("role %q: unsupported role (expected solo, hub, or node)", c.Role)
	}
	if strings.TrimSpace(c.Database.Driver) != "" {
		if _, err := normalizeDBDriver(c.Database.Driver); err != nil {
			return err
		}
	}

	// Provider URLs, budgets, and per-million-token pricing validation.
	if rawMode := strings.TrimSpace(c.Provider.AIMode); rawMode != "" {
		norm, ok := NormalizeAIMode(rawMode)
		if !ok {
			return fmt.Errorf("provider.ai_mode %q: unsupported mode (expected eco, balanced, or deep)", c.Provider.AIMode)
		}
		c.Provider.AIMode = norm
	}
	for _, u := range []struct {
		field string
		val   string
	}{
		{"provider.base_url", c.Provider.BaseURL},
		{"provider.tier2_base_url", c.Provider.Tier2BaseURL},
		{"provider.fallback_base_url", c.Provider.FallbackBaseURL},
	} {
		if u.val != "" {
			if err := validateHTTPURLNoUserinfo(u.field, u.val); err != nil {
				return err
			}
		}
	}
	for _, f := range []struct {
		field string
		val   float64
	}{
		{"provider.daily_budget_usd", c.Provider.DailyBudgetUSD},
		{"provider.input_cost_per_m", c.Provider.InputCostPerM},
		{"provider.output_cost_per_m", c.Provider.OutputCostPerM},
		{"provider.cached_input_cost_per_m", c.Provider.CachedInputCostPerM},
		{"provider.tier2_input_cost_per_m", c.Provider.Tier2InputCostPerM},
		{"provider.tier2_output_cost_per_m", c.Provider.Tier2OutputCostPerM},
		{"provider.tier2_cached_input_cost_per_m", c.Provider.Tier2CachedInputCostPerM},
	} {
		if err := validateNonNegativeFinite(f.field, f.val); err != nil {
			return err
		}
	}

	if c.Alerting.AlertWebhookURL != "" {
		if err := validateHTTPURLNoUserinfo("alerting.alert_webhook_url", c.Alerting.AlertWebhookURL); err != nil {
			return err
		}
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

	// CloudConfig validation.
	cloudProv := strings.ToLower(strings.TrimSpace(c.Cloud.Provider))
	switch cloudProv {
	case "", "none", "noop", "hetzner", "proxmox", "webhook":
	default:
		return fmt.Errorf("cloud.provider %q: unsupported provider (expected hetzner, proxmox, webhook, or none)", c.Cloud.Provider)
	}
	if (cloudProv == "hetzner" || cloudProv == "proxmox" || cloudProv == "webhook") && c.Cloud.InstanceID != "" {
		if err := ValidateCloudInstanceID(cloudProv, c.Cloud.InstanceID); err != nil {
			return fmt.Errorf("cloud.instance_id: %w", err)
		}
	}
	if c.Cloud.Endpoint != "" {
		if err := validateCloudURL("cloud.endpoint", c.Cloud.Endpoint, true); err != nil {
			return err
		}
	}
	if c.Cloud.WebhookURL != "" {
		if err := validateCloudURL("cloud.webhook_url", c.Cloud.WebhookURL, false); err != nil {
			return err
		}
	}
	if c.Cloud.TLSCAFile != "" {
		if err := validateTLSCAFile("cloud.tls_ca_file", c.Cloud.TLSCAFile); err != nil {
			return err
		}
	}
	if c.Cloud.TLSCertFP != "" {
		if err := validateCertFingerprintSHA256("cloud.tls_cert_fp", c.Cloud.TLSCertFP); err != nil {
			return err
		}
	}
	if c.Cloud.HTTPTimeoutSec < 0 || c.Cloud.HTTPTimeoutSec > 600 {
		return fmt.Errorf("cloud.http_timeout_sec %d: must be between 0 and 600", c.Cloud.HTTPTimeoutSec)
	}

	// Hub.NodeCloudBindings validation.
	for nodeID, binding := range c.Hub.NodeCloudBindings {
		if strings.TrimSpace(nodeID) == "" {
			return fmt.Errorf("hub.node_cloud_bindings: empty node ID")
		}
		prov := strings.ToLower(strings.TrimSpace(binding.Provider))
		if prov != "hetzner" && prov != "proxmox" && prov != "webhook" {
			return fmt.Errorf("hub.node_cloud_bindings[%q].provider %q: expected hetzner, proxmox, or webhook", nodeID, binding.Provider)
		}
		if err := ValidateCloudInstanceID(prov, binding.InstanceID); err != nil {
			return fmt.Errorf("hub.node_cloud_bindings[%q]: %w", nodeID, err)
		}
	}
	return nil
}

// HasPlaintextSecrets reports whether any secret field in c is populated.
func (c *Config) HasPlaintextSecrets() bool {
	if c == nil {
		return false
	}
	if strings.TrimSpace(c.Provider.APIKey) != "" ||
		strings.TrimSpace(c.Provider.Tier2APIKey) != "" ||
		strings.TrimSpace(c.Provider.FallbackAPIKey) != "" ||
		strings.TrimSpace(c.Telegram.BotToken) != "" ||
		strings.TrimSpace(c.Web.AuthToken) != "" ||
		strings.TrimSpace(c.Database.Password) != "" ||
		dsnHasPassword(c.Database.DSN) ||
		strings.TrimSpace(c.Cloud.APIToken) != "" ||
		strings.TrimSpace(c.Cloud.WebhookSecret) != "" ||
		strings.TrimSpace(c.Alerting.AlertWebhookURL) != "" ||
		strings.TrimSpace(c.Alerting.AlertWebhookSecret) != "" {
		return true
	}
	for _, v := range c.Cloud.WebhookHeaders {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// ConfigHasPlaintextSecrets parses the YAML config file at path directly (without
// applying DefaultConfig or environment overrides) and reports whether it contains
// any plaintext secrets. If the file exists but cannot be read or parsed as YAML,
// it fails closed (returns true) so IntrusionCollector treats reads as critical.
func ConfigHasPlaintextSecrets(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return false
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return true
	}
	return cfg.HasPlaintextSecrets()
}

func isSharedSystemDir(dir string) bool {
	clean := filepath.Clean(dir)
	switch clean {
	case ".", "/", "/etc", "/tmp", "/var", "/var/tmp", "/home", "/root", "/usr":
		return true
	}
	if tmp := filepath.Clean(os.TempDir()); tmp != "" && clean == tmp {
		return true
	}
	return false
}

// Save writes cfg atomically as YAML to path (0600 by default, or preserving
// intentional 0640 group-readable permissions such as /etc/vigil/config.yaml
// owned by root:vigil), omitting env-injected secret overrides.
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
	if !isSharedSystemDir(dir) {
		if info, statErr := os.Stat(dir); statErr == nil {
			perm := info.Mode().Perm()
			if perm != 0o700 && perm != 0o750 {
				// #nosec G302 -- directory requires 0700 (or preserved 0750 root:vigil) for traversal
				if err := os.Chmod(dir, 0o700); err != nil {
					return fmt.Errorf("chmod config dir %s: %w", dir, err)
				}
			}
		}
	}

	fileMode := os.FileMode(0o600)
	preserveGID := -1
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o640 {
		fileMode = 0o640
		if gid, ok := preserveFileGroup(path); ok {
			preserveGID = gid
		}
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

	// #nosec G302 -- 0600 by default, or preserves intentional 0640 root:vigil readable config mode
	if err := tmp.Chmod(fileMode); err != nil {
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
	if preserveGID >= 0 {
		if err := restoreFileGroup(tmpPath, preserveGID); err != nil {
			return fmt.Errorf("chown temp config group: %w", err)
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename config into place: %w", err)
	}
	cleanup = false
	// #nosec G302 -- 0600 by default, or preserves intentional 0640 root:vigil readable config mode
	if err := os.Chmod(path, fileMode); err != nil {
		return fmt.Errorf("chmod config: %w", err)
	}
	return nil
}

// HubRuntimeStateFilename stores mutable Hub runtime settings inside
// /var/lib/vigil-hub so unprivileged vigil-hub never needs write access to /etc/vigil.
const HubRuntimeStateFilename = "hub-state.yaml"

// HubRuntimePolicyState persists mutable Hub policy overrides (pointer preserves explicit false).
type HubRuntimePolicyState struct {
	AutonomousMode *bool `yaml:"autonomous_mode,omitempty" json:"autonomous_mode,omitempty"`
}

// HubRuntimeState holds Hub settings mutable at runtime via the Web UI/API.
type HubRuntimeState struct {
	Provider *ProviderConfig        `yaml:"provider,omitempty" json:"provider,omitempty"`
	Policy   *HubRuntimePolicyState `yaml:"policy,omitempty" json:"policy,omitempty"`
}

// SaveHubRuntimeState writes sanitized Hub provider and autonomous_mode runtime
// state atomically (0700 dir / 0600 file), omitting env-injected secrets.
func SaveHubRuntimeState(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config is required")
	}
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." {
		return errors.New("hub runtime state path is required")
	}

	san := cfg.sanitizedForSave()
	auto := san.Policy.AutonomousMode
	st := HubRuntimeState{
		Provider: &san.Provider,
		Policy: &HubRuntimePolicyState{
			AutonomousMode: &auto,
		},
	}
	data, err := yaml.Marshal(&st)
	if err != nil {
		return fmt.Errorf("marshal hub runtime state: %w", err)
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create hub runtime state dir %s: %w", dir, err)
	}
	if !isSharedSystemDir(dir) {
		if info, statErr := os.Stat(dir); statErr == nil && info.Mode().Perm() != 0o700 {
			// #nosec G302 -- hub state directory requires 0700
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("chmod hub runtime state dir %s: %w", dir, err)
			}
		}
	}

	tmp, err := os.CreateTemp(dir, ".vigil-hub-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp hub runtime state: %w", err)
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
		return fmt.Errorf("chmod temp hub runtime state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp hub runtime state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp hub runtime state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp hub runtime state: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return fmt.Errorf("rename hub runtime state into place: %w", err)
	}
	cleanup = false
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		return fmt.Errorf("chmod hub runtime state: %w", err)
	}
	return nil
}

// ApplyHubRuntimeState overlays persisted Hub runtime overrides onto cfg when
// path exists, re-applying VIGIL_* environment overrides and Validate().
func ApplyHubRuntimeState(path string, cfg *Config) (bool, error) {
	if cfg == nil {
		return false, errors.New("config is required")
	}
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." {
		return false, nil
	}
	data, err := os.ReadFile(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read hub runtime state %s: %w", cleanPath, err)
	}

	var st HubRuntimeState
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&st); err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("parse hub runtime state %s: %w", cleanPath, err)
	}

	if st.Provider != nil {
		cfg.Provider = *st.Provider
		// Reset env-override provenance for replaced provider API keys so
		// ApplyEnvOverrides treats the overlay values as current originals.
		cfg.env.hasProviderAPIKey = false
		cfg.env.hasTier2APIKey = false
		cfg.env.hasFallbackAPIKey = false
	}
	if st.Policy != nil && st.Policy.AutonomousMode != nil {
		cfg.Policy.AutonomousMode = *st.Policy.AutonomousMode
	}

	cfg.ApplyEnvOverrides()
	if err := cfg.Validate(); err != nil {
		return false, fmt.Errorf("validate config after applying hub runtime state %s: %w", cleanPath, err)
	}
	return true, nil
}
