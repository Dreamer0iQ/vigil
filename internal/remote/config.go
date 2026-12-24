// Package remote implements vigil's cross-platform, key-only SSH transport,
// SSH host discovery, remote Hub profile persistence, dynamic token discovery,
// and typed Hub HTTP/SSE client.
package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultSSHPort is the standard SSH port used when a profile omits ssh_port.
	DefaultSSHPort = 22
	// DefaultRemoteURL is the loopback Hub API endpoint dialed through the SSH tunnel.
	DefaultRemoteURL = "http://127.0.0.1:9090"

	// TokenModeDynamic fetches the Hub Web UI access token dynamically over SSH
	// and keeps it in memory only (never written to disk).
	TokenModeDynamic = "dynamic"
	// TokenModeCached stores a user-provided Hub access token inside the 0600 remotes file.
	TokenModeCached = "cached"

	// EnvRemotesPath overrides the default remotes.yaml path when non-empty.
	EnvRemotesPath = "VIGIL_REMOTES_PATH"
)

var (
	// ErrProfileNotFound is returned when a named remote profile does not exist.
	ErrProfileNotFound = errors.New("remote profile not found")
	// ErrNoActiveProfile is returned when resolving an empty profile name with no active profile.
	ErrNoActiveProfile = errors.New("no active remote profile configured")
	// ErrProfileNameConflict is returned when an auto-detected profile name collides with a different host.
	ErrProfileNameConflict = errors.New("remote profile name already exists for a different host")

	validProfileNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// IsValidProfileName reports whether name satisfies ^[A-Za-z0-9._-]{1,64}$.
func IsValidProfileName(name string) bool {
	return validProfileNameRE.MatchString(name)
}

// RemoteProfile describes a saved remote vigil Hub reachable via SSH key auth.
type RemoteProfile struct {
	Name           string    `yaml:"name" json:"name"`
	SSHHost        string    `yaml:"ssh_host" json:"ssh_host"`
	SSHPort        int       `yaml:"ssh_port,omitempty" json:"ssh_port,omitempty"`
	SSHUser        string    `yaml:"ssh_user,omitempty" json:"ssh_user,omitempty"`
	SSHAlias       string    `yaml:"ssh_alias,omitempty" json:"ssh_alias,omitempty"`
	IdentityFile   string    `yaml:"identity_file,omitempty" json:"identity_file,omitempty"`
	ProxyJump      string    `yaml:"proxy_jump,omitempty" json:"proxy_jump,omitempty"`
	HostKeyFP      string    `yaml:"host_key_fp,omitempty" json:"host_key_fp,omitempty"`
	RemoteURL      string    `yaml:"remote_url,omitempty" json:"remote_url,omitempty"`
	AuthToken      string    `yaml:"auth_token,omitempty" json:"-"`
	TokenMode      string    `yaml:"token_mode,omitempty" json:"token_mode,omitempty"`
	TLSSkipVerify  bool      `yaml:"tls_skip_verify,omitempty" json:"tls_skip_verify,omitempty"`
	LastHubVersion string    `yaml:"last_hub_version,omitempty" json:"last_hub_version,omitempty"`
	AddedAt        time.Time `yaml:"added_at,omitempty" json:"added_at,omitempty"`
}

// HasCachedToken reports whether this profile carries a cached bearer token.
func (p RemoteProfile) HasCachedToken() bool {
	return strings.TrimSpace(p.AuthToken) != ""
}

// MarshalJSON redacts AuthToken (tagged json:"-") and exposes a safe has_cached_token boolean.
func (p RemoteProfile) MarshalJSON() ([]byte, error) {
	type remoteProfileAlias RemoteProfile
	return json.Marshal(struct {
		remoteProfileAlias
		HasCachedToken bool `json:"has_cached_token,omitempty"`
	}{
		remoteProfileAlias: remoteProfileAlias(p),
		HasCachedToken:     p.HasCachedToken(),
	})
}

// WithDefaults returns a normalized copy of p with default port, URL, and token mode applied.
func (p RemoteProfile) WithDefaults() RemoteProfile {
	p.Name = strings.TrimSpace(p.Name)
	p.SSHHost = strings.TrimSpace(SanitizeRemoteText(p.SSHHost))
	p.SSHUser = strings.TrimSpace(SanitizeRemoteText(p.SSHUser))
	p.SSHAlias = strings.TrimSpace(SanitizeRemoteText(p.SSHAlias))
	p.IdentityFile = strings.TrimSpace(p.IdentityFile)
	p.ProxyJump = strings.TrimSpace(SanitizeRemoteText(p.ProxyJump))
	p.HostKeyFP = strings.TrimSpace(SanitizeRemoteText(p.HostKeyFP))
	p.RemoteURL = strings.TrimSpace(p.RemoteURL)
	p.AuthToken = strings.TrimSpace(p.AuthToken)
	p.LastHubVersion = strings.TrimSpace(SanitizeRemoteText(p.LastHubVersion))

	if p.SSHPort <= 0 {
		p.SSHPort = DefaultSSHPort
	}
	if p.RemoteURL == "" {
		p.RemoteURL = DefaultRemoteURL
	}
	p.TokenMode = strings.ToLower(strings.TrimSpace(p.TokenMode))
	if p.TokenMode == "" {
		p.TokenMode = TokenModeDynamic
	}
	return p
}

// Validate checks that p contains valid SSH target, port, URL, and token mode fields.
func (p RemoteProfile) Validate() error {
	n := p.WithDefaults()
	if n.Name == "" {
		return errors.New("remote profile name is required")
	}
	if !IsValidProfileName(n.Name) {
		return fmt.Errorf("invalid remote profile name %q (must match ^[A-Za-z0-9._-]{1,64}$)", n.Name)
	}
	if n.SSHHost == "" {
		return errors.New("remote profile ssh_host is required")
	}
	if n.SSHPort < 1 || n.SSHPort > 65535 {
		return fmt.Errorf("invalid ssh_port %d (must be 1-65535)", n.SSHPort)
	}
	if n.TokenMode != TokenModeDynamic && n.TokenMode != TokenModeCached {
		return fmt.Errorf("invalid token_mode %q (must be %q or %q)", n.TokenMode, TokenModeDynamic, TokenModeCached)
	}
	u, err := url.Parse(n.RemoteURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return fmt.Errorf("invalid remote_url %q (expected clean http:// or https:// base URL)", n.RemoteURL)
	}
	return nil
}

// SSHTarget formats the profile's SSH destination as "[user@]host[:port]".
func (p RemoteProfile) SSHTarget() string {
	n := p.WithDefaults()
	host := n.SSHHost
	if host == "" {
		host = n.SSHAlias
	}
	if host == "" {
		return ""
	}
	var dst string
	if n.SSHPort != DefaultSSHPort {
		dst = net.JoinHostPort(host, strconv.Itoa(n.SSHPort))
	} else {
		dst = host
	}
	if n.SSHUser != "" {
		return n.SSHUser + "@" + dst
	}
	return dst
}

// RemotesConfig is the persisted set of remote vigil Hub profiles.
type RemotesConfig struct {
	Active  string                   `yaml:"active,omitempty" json:"active,omitempty"`
	Remotes map[string]RemoteProfile `yaml:"remotes" json:"remotes"`
}

// DefaultRemotesPath returns the path to the remotes.yaml profile store.
// If VIGIL_REMOTES_PATH is set, it takes precedence over ~/.config/vigil/remotes.yaml.
func DefaultRemotesPath() string {
	if override := strings.TrimSpace(os.Getenv(EnvRemotesPath)); override != "" {
		return filepath.Clean(expandTilde(override))
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".config", "vigil", "remotes.yaml")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "vigil", "remotes.yaml")
	}
	return filepath.Join(".", ".config", "vigil", "remotes.yaml")
}

// LoadRemotes loads the remote profiles from path (or DefaultRemotesPath when empty).
// A missing file returns an empty, initialized RemotesConfig without error.
func LoadRemotes(path string) (*RemotesConfig, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultRemotesPath()
	} else {
		path = filepath.Clean(expandTilde(path))
	}

	cfg := &RemotesConfig{
		Remotes: make(map[string]RemoteProfile),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read remotes config %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, nil
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse remotes config %s: %w", path, err)
	}
	if cfg.Remotes == nil {
		cfg.Remotes = make(map[string]RemoteProfile)
	}
	cfg.Active = strings.TrimSpace(cfg.Active)

	normalized := make(map[string]RemoteProfile, len(cfg.Remotes))
	for k, p := range cfg.Remotes {
		name := strings.TrimSpace(k)
		if p.Name == "" {
			p.Name = name
		}
		p = p.WithDefaults()
		if p.TokenMode == TokenModeDynamic {
			p.AuthToken = ""
		}
		normalized[p.Name] = p
	}
	cfg.Remotes = normalized
	return cfg, nil
}

// SaveRemotes atomically writes cfg to path (or DefaultRemotesPath when empty)
// using 0700 directory permissions and 0600 file permissions.
// Any AuthToken on a profile with TokenMode == "dynamic" is stripped before writing.
func SaveRemotes(path string, cfg *RemotesConfig) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultRemotesPath()
	} else {
		path = filepath.Clean(expandTilde(path))
	}

	out := RemotesConfig{
		Remotes: make(map[string]RemoteProfile),
	}
	if cfg != nil {
		out.Active = strings.TrimSpace(cfg.Active)
		for k, p := range cfg.Remotes {
			if strings.TrimSpace(p.Name) == "" {
				p.Name = strings.TrimSpace(k)
			}
			p = p.WithDefaults()
			if p.TokenMode == TokenModeDynamic {
				p.AuthToken = ""
			}
			if p.Name != "" {
				out.Remotes[p.Name] = p
			}
		}
	}

	raw, err := yaml.Marshal(&out)
	if err != nil {
		return fmt.Errorf("marshal remotes config: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create remotes config dir %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" {
		// #nosec G302 -- directory requires 0700 (owner rwx) for traversal
		_ = os.Chmod(dir, 0o700)
	}

	tmp, err := os.CreateTemp(dir, ".remotes-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("create temp remotes file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			cleanup()
			return fmt.Errorf("chmod temp remotes file: %w", err)
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write temp remotes file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp remotes file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp remotes file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace remotes file %s: %w", path, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("chmod remotes file %s: %w", path, err)
		}
	}
	return nil
}

// AddOrUpdate validates, normalizes, and inserts or replaces a RemoteProfile.
// If no active profile is currently set, the added profile becomes active.
func (c *RemotesConfig) AddOrUpdate(p RemoteProfile) error {
	if c == nil {
		return errors.New("nil RemotesConfig")
	}
	p = p.WithDefaults()
	if err := p.Validate(); err != nil {
		return err
	}
	if p.TokenMode == TokenModeDynamic {
		p.AuthToken = ""
	}
	if c.Remotes == nil {
		c.Remotes = make(map[string]RemoteProfile)
	}
	if existing, ok := c.Remotes[p.Name]; ok && p.AddedAt.IsZero() && !existing.AddedAt.IsZero() {
		p.AddedAt = existing.AddedAt
	}
	if p.AddedAt.IsZero() {
		p.AddedAt = time.Now().UTC()
	}
	c.Remotes[p.Name] = p
	if strings.TrimSpace(c.Active) == "" {
		c.Active = p.Name
	}
	return nil
}

// SetActive marks the named profile as the default active remote.
func (c *RemotesConfig) SetActive(name string) error {
	if c == nil {
		return errors.New("nil RemotesConfig")
	}
	name = strings.TrimSpace(name)
	if _, ok := c.Remotes[name]; !ok {
		return fmt.Errorf("%w: %q", ErrProfileNotFound, name)
	}
	c.Active = name
	return nil
}

// Remove deletes the named profile. If it was active, the first remaining
// profile alphabetically becomes active (or empty if none remain).
func (c *RemotesConfig) Remove(name string) error {
	if c == nil {
		return errors.New("nil RemotesConfig")
	}
	name = strings.TrimSpace(name)
	if _, ok := c.Remotes[name]; !ok {
		return fmt.Errorf("%w: %q", ErrProfileNotFound, name)
	}
	delete(c.Remotes, name)
	if c.Active == name {
		c.Active = ""
		remaining := c.List()
		if len(remaining) > 0 {
			c.Active = remaining[0].Name
		}
	}
	return nil
}

// Resolve returns the named profile (or the active profile when name is empty).
// If name is not found by exact key, Resolve falls back to a unique case-insensitive
// match on profile Name or SSHAlias.
func (c *RemotesConfig) Resolve(name string) (*RemoteProfile, error) {
	if c == nil || len(c.Remotes) == 0 {
		if strings.TrimSpace(name) == "" {
			return nil, ErrNoActiveProfile
		}
		return nil, fmt.Errorf("%w: %q", ErrProfileNotFound, strings.TrimSpace(name))
	}
	name = strings.TrimSpace(name)
	if name == "" {
		if active := strings.TrimSpace(c.Active); active != "" {
			if p, ok := c.Remotes[active]; ok {
				cp := p.WithDefaults()
				return &cp, nil
			}
			return nil, fmt.Errorf("%w: active profile %q", ErrProfileNotFound, active)
		}
		if len(c.Remotes) == 1 {
			for _, p := range c.Remotes {
				cp := p.WithDefaults()
				return &cp, nil
			}
		}
		return nil, ErrNoActiveProfile
	}

	if p, ok := c.Remotes[name]; ok {
		cp := p.WithDefaults()
		return &cp, nil
	}

	var matched *RemoteProfile
	for _, p := range c.Remotes {
		if strings.EqualFold(p.Name, name) || (p.SSHAlias != "" && strings.EqualFold(p.SSHAlias, name)) {
			if matched != nil {
				return nil, fmt.Errorf("%w: ambiguous profile reference %q", ErrProfileNotFound, name)
			}
			cp := p.WithDefaults()
			matched = &cp
		}
	}
	if matched != nil {
		return matched, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrProfileNotFound, name)
}

// List returns all saved profiles sorted alphabetically by Name.
func (c *RemotesConfig) List() []RemoteProfile {
	if c == nil || len(c.Remotes) == 0 {
		return []RemoteProfile{}
	}
	out := make([]RemoteProfile, 0, len(c.Remotes))
	for _, p := range c.Remotes {
		out = append(out, p.WithDefaults())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func expandTilde(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || path[0] != '~' {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return path
	}
	if path == "~" {
		return home
	}
	if len(path) > 1 && (path[1] == '/' || path[1] == '\\') {
		return filepath.Join(home, path[2:])
	}
	return path
}
