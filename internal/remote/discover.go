package remote

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
)

const (
	remoteTokenCmd         = "sudo -n vigil token 2>/dev/null || vigil token 2>/dev/null"
	remoteTokenFallbackCmd = "sudo -n /usr/local/bin/vigil token 2>/dev/null || /usr/local/bin/vigil token 2>/dev/null"
	remoteVersionCmd       = "vigil version 2>/dev/null || /usr/local/bin/vigil version 2>/dev/null"
)

var (
	// ErrVigilNotInstalled is returned when the remote host does not have the vigil binary installed.
	ErrVigilNotInstalled = errors.New("vigil is not installed on the remote host")
	// ErrTokenUnavailable is returned when 'vigil token' could not be retrieved automatically over SSH.
	ErrTokenUnavailable = errors.New("could not retrieve remote Hub access token")
)

// SanitizeRemoteText strips ANSI/VT escape sequences (CSI, OSC, DCS, APC, etc.),
// all C0/C1 control characters (including newlines), and Unicode BiDi control
// characters from remote-supplied single-line metadata before storing or printing.
func SanitizeRemoteText(s string) string {
	return sanitizeRemoteText(s, false)
}

func sanitizeRemoteText(s string, allowNewlines bool) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = ansi.Strip(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			if allowNewlines {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		case r == '\t':
			b.WriteByte(' ')
		case r == '\r':
			// Drop bare CR to prevent line-overwrite spoofing.
		case r >= 0x00 && r <= 0x1F:
			// Drop all remaining C0 control runes.
		case r == 0x7F || (r >= 0x80 && r <= 0x9F):
			// Drop DEL and all C1 control runes.
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F:
			// Drop Unicode BiDi override / isolate / directional mark controls.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ParseVigilTokenOutput parses the stdout of `vigil token`, extracting the Hub
// loopback Web UI URL and bearer access token.
func ParseVigilTokenOutput(out string) (remoteURL, token string, ok bool) {
	cleaned := sanitizeRemoteText(out, true)
	sawURL := false
	for _, rawLine := range strings.Split(cleaned, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "web ui url:"):
			val := strings.TrimSpace(line[len("web ui url:"):])
			if val != "" {
				sawURL = true
				norm, valid := normalizeDiscoveredRemoteURL(val)
				if !valid {
					return "", "", false
				}
				remoteURL = norm
			}
		case strings.HasPrefix(lower, "access token:"):
			val := strings.TrimSpace(line[len("access token:"):])
			if val != "" {
				if strings.ContainsAny(val, " \t\r\n") {
					return "", "", false
				}
				token = val
			}
		}
	}

	if token == "" {
		return "", "", false
	}
	if !sawURL || remoteURL == "" {
		remoteURL = DefaultRemoteURL
	}
	norm, valid := normalizeDiscoveredRemoteURL(remoteURL)
	if !valid {
		return "", "", false
	}
	return norm, token, true
}

// normalizeDiscoveredRemoteURL validates and canonicalizes an auto-discovered Hub URL
// returned by remote `vigil token`. To prevent SSRF pivots through the SSH tunnel,
// auto-discovered URLs MUST use http/https, MUST target a loopback host (with wildcard
// bind addresses 0.0.0.0 / :: / empty normalized to loopback), and MUST NOT contain
// userinfo, query parameters, fragments, or a non-empty path.
func normalizeDiscoveredRemoteURL(raw string) (string, bool) {
	raw = strings.TrimSpace(SanitizeRemoteText(raw))
	if raw == "" {
		return DefaultRemoteURL, true
	}
	// Handle listen strings like "http://:9090" produced when web.listen is ":9090".
	if strings.HasPrefix(raw, "http://:") {
		raw = "http://127.0.0.1:" + strings.TrimPrefix(raw, "http://:")
	} else if strings.HasPrefix(raw, "https://:") {
		raw = "https://127.0.0.1:" + strings.TrimPrefix(raw, "https://:")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}

	host := u.Hostname()
	port := u.Port()
	if port != "" {
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return "", false
		}
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	if !isLoopbackHostname(host) {
		return "", false
	}

	var hostPort string
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	} else {
		hostPort = host
	}
	return scheme + "://" + hostPort, true
}

// FetchRemoteToken runs `vigil token` over an established SSHTunnel to dynamically
// retrieve the remote Hub's loopback Web UI URL and bearer access token.
func FetchRemoteToken(ctx context.Context, tunnel *SSHTunnel) (remoteURL, token string, err error) {
	if tunnel == nil {
		return "", "", ErrNotConnected
	}
	out, runErr := tunnel.RunCommand(ctx, remoteTokenCmd)
	if u, tok, ok := ParseVigilTokenOutput(out); ok {
		return u, tok, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return "", "", ctx.Err()
	}

	// Fallback for non-interactive SSH environments where /usr/local/bin is absent from PATH.
	if out2, err2 := tunnel.RunCommand(ctx, remoteTokenFallbackCmd); err2 == nil || out2 != "" {
		if u, tok, ok := ParseVigilTokenOutput(out2); ok {
			return u, tok, nil
		}
	}

	if runErr != nil {
		return "", "", fmt.Errorf("%w: %v", ErrTokenUnavailable, runErr)
	}
	return "", "", ErrTokenUnavailable
}

// PairOptions configures Smart Connect probing and pairing with a remote vigil Hub.
type PairOptions struct {
	Target             string
	Name               string
	IdentityFile       string
	ProxyJump          string
	RemoteURL          string
	TLSSkipVerify      bool
	KnownHostsPath     string
	DisableSSHAgent    bool
	DisableDefaultKeys bool
	Timeout            time.Duration
	PassphraseFn       func(keyPath string) (string, error)
	TrustHostKeyFn     func(host, keyType, fp string) (bool, error)
	ManualTokenFn      func(remoteURL string) (string, error)
	OnStatus           func(msg string)
	// ExistingConfig optionally provides the current RemotesConfig so auto-detected
	// profile names are disambiguated rather than overwriting a different Hub.
	ExistingConfig *RemotesConfig
	// RemotesPath optionally overrides the remotes.yaml path consulted for collision checks
	// when Name is auto-detected and ExistingConfig is nil.
	RemotesPath string
}

func (o PairOptions) report(msg string) {
	if o.OnStatus != nil {
		o.OnStatus(msg)
	}
}

// ProbeAndPair connects to a remote Linux host using strict SSH key-only auth,
// verifies vigil is installed, retrieves the Hub access token (dynamically via SSH
// or via ManualTokenFn fallback), checks GET /api/overview over the in-process tunnel,
// names the profile safely (preferring explicit Name, then local SSHAlias, then
// validated remote node_name, disambiguated against existing profiles), and returns
// the profile and live Overview.
func ProbeAndPair(ctx context.Context, opts PairOptions) (*RemoteProfile, *Overview, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return nil, nil, errors.New("target SSH host is required")
	}

	explicitName := strings.TrimSpace(opts.Name)
	if explicitName != "" && !IsValidProfileName(explicitName) {
		return nil, nil, fmt.Errorf("invalid remote profile name %q (must match ^[A-Za-z0-9._-]{1,64}$)", explicitName)
	}

	resolved := ResolveSSHHost(target)
	if resolved.HostName == "" {
		return nil, nil, fmt.Errorf("could not parse SSH target %q", target)
	}

	profile := RemoteProfile{
		SSHHost:       resolved.HostName,
		SSHPort:       resolved.Port,
		SSHUser:       resolved.User,
		SSHAlias:      resolved.Alias,
		IdentityFile:  strings.TrimSpace(opts.IdentityFile),
		ProxyJump:     strings.TrimSpace(opts.ProxyJump),
		RemoteURL:     strings.TrimSpace(opts.RemoteURL),
		TokenMode:     TokenModeDynamic,
		TLSSkipVerify: opts.TLSSkipVerify,
	}
	if profile.ProxyJump == "" {
		profile.ProxyJump = resolved.ProxyJump
	}
	profile = profile.WithDefaults()

	dialOpts := DialOptions{
		PassphraseFn:       opts.PassphraseFn,
		TrustHostKeyFn:     opts.TrustHostKeyFn,
		Timeout:            opts.Timeout,
		KeepAliveInterval:  -1, // Short-lived pairing tunnel does not need background keepalives.
		KnownHostsPath:     opts.KnownHostsPath,
		DisableSSHAgent:    opts.DisableSSHAgent,
		DisableDefaultKeys: opts.DisableDefaultKeys,
	}

	opts.report(fmt.Sprintf("Connecting to %s via SSH key...", profile.SSHTarget()))
	tunnel := NewSSHTunnel(profile, dialOpts)
	if err := tunnel.Connect(ctx); err != nil {
		return nil, nil, err
	}
	defer tunnel.Close()

	profile.HostKeyFP = tunnel.HostKeyFP()

	opts.report("Checking remote vigil installation...")
	verOut, verErr := tunnel.RunCommand(ctx, remoteVersionCmd)
	version, hasVigil := parseVigilVersionOutput(verOut)
	if !hasVigil {
		if verErr != nil {
			return nil, nil, fmt.Errorf("%w on %s: %v", ErrVigilNotInstalled, profile.SSHTarget(), verErr)
		}
		return nil, nil, fmt.Errorf("%w on %s", ErrVigilNotInstalled, profile.SSHTarget())
	}
	profile.LastHubVersion = SanitizeRemoteText(version)

	opts.report("Fetching Hub access token over SSH...")
	var sessionToken string
	discURL, discTok, tokErr := FetchRemoteToken(ctx, tunnel)
	if tokErr == nil && discTok != "" {
		if strings.TrimSpace(opts.RemoteURL) == "" && discURL != "" {
			profile.RemoteURL = discURL
		}
		profile.TokenMode = TokenModeDynamic
		profile.AuthToken = ""
		sessionToken = discTok
	} else {
		if opts.ManualTokenFn == nil {
			return nil, nil, fmt.Errorf("%w (run 'sudo vigil token' on %s or pass a manual token): %v",
				ErrTokenUnavailable, profile.SSHTarget(), tokErr)
		}
		opts.report("Passwordless token fetch unavailable; requesting manual token...")
		manualTok, mErr := opts.ManualTokenFn(profile.RemoteURL)
		if mErr != nil {
			return nil, nil, fmt.Errorf("read manual Hub token: %w", mErr)
		}
		manualTok = strings.TrimSpace(manualTok)
		if manualTok == "" {
			return nil, nil, errors.New("empty Hub access token provided")
		}
		profile.TokenMode = TokenModeCached
		profile.AuthToken = manualTok
		sessionToken = manualTok
	}

	opts.report("Verifying Hub API through SSH tunnel...")
	client, err := newClientWithTunnel(profile, tunnel, sessionToken, false)
	if err != nil {
		return nil, nil, err
	}

	overview, err := client.Overview(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("verify Hub API at %s: %w", profile.RemoteURL, err)
	}
	if overview.Version == "" {
		overview.Version = profile.LastHubVersion
	} else {
		overview.Version = SanitizeRemoteText(overview.Version)
	}

	profile.Name = chooseProfileName(explicitName, profile.SSHAlias, overview.NodeName, profile.SSHHost)
	if explicitName == "" {
		existingCfg := opts.ExistingConfig
		if existingCfg == nil {
			if loaded, lErr := LoadRemotes(opts.RemotesPath); lErr == nil {
				existingCfg = loaded
			}
		}
		if existingCfg != nil {
			profile.Name = EnsureUniqueProfileName(existingCfg, profile.Name, profile.SSHHost, profile.SSHPort, profile.HostKeyFP)
		}
	}

	profile.AddedAt = time.Now().UTC()
	profile = profile.WithDefaults()
	if profile.TokenMode == TokenModeDynamic {
		profile.AuthToken = ""
	}
	if err := profile.Validate(); err != nil {
		return nil, nil, err
	}
	return &profile, overview, nil
}

func parseVigilVersionOutput(out string) (version string, ok bool) {
	cleaned := strings.TrimSpace(sanitizeRemoteText(out, true))
	if cleaned == "" {
		return "", false
	}
	firstLine := strings.TrimSpace(strings.Split(cleaned, "\n")[0])
	fields := strings.Fields(firstLine)
	for i, f := range fields {
		if strings.EqualFold(f, "vigil") {
			if i+1 < len(fields) {
				ver := strings.TrimSpace(SanitizeRemoteText(fields[i+1]))
				if runes := []rune(ver); len(runes) > 64 {
					ver = string(runes[:64])
				}
				if ver == "" {
					return "unknown", true
				}
				return ver, true
			}
			return "unknown", true
		}
	}
	return "", false
}

// chooseProfileName selects a validated profile name, preferring local operator
// inputs (explicitName, then ~/.ssh/config sshAlias) over remote-supplied nodeName.
func chooseProfileName(explicitName, sshAlias, nodeName, sshHost string) string {
	if c := strings.TrimSpace(explicitName); IsValidProfileName(c) {
		return c
	}
	if c := strings.TrimSpace(SanitizeRemoteText(sshAlias)); IsValidProfileName(c) {
		return c
	}
	if c := strings.TrimSpace(SanitizeRemoteText(nodeName)); IsValidProfileName(c) {
		return c
	}
	if c := sanitizeProfileNameCandidate(sshHost); IsValidProfileName(c) {
		return c
	}
	return "vigil-hub"
}

func sanitizeProfileNameCandidate(raw string) string {
	raw = strings.TrimSpace(SanitizeRemoteText(raw))
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ':' || r == ' ':
			b.WriteByte('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := strings.Trim(b.String(), "-.")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func sameRemoteEndpoint(existing RemoteProfile, sshHost string, sshPort int, hostKeyFP string) bool {
	e := existing.WithDefaults()
	if sshPort <= 0 {
		sshPort = DefaultSSHPort
	}
	if !strings.EqualFold(strings.TrimSpace(e.SSHHost), strings.TrimSpace(sshHost)) || e.SSHPort != sshPort {
		return false
	}
	eFP := strings.TrimSpace(e.HostKeyFP)
	nFP := strings.TrimSpace(hostKeyFP)
	if eFP != "" && nFP != "" && eFP != nFP {
		return false
	}
	return true
}

func findProfileCaseInsensitive(cfg *RemotesConfig, name string) (RemoteProfile, bool) {
	if cfg == nil || len(cfg.Remotes) == 0 {
		return RemoteProfile{}, false
	}
	if existing, ok := cfg.Remotes[name]; ok {
		return existing, true
	}
	for k, p := range cfg.Remotes {
		if strings.EqualFold(k, name) || strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return RemoteProfile{}, false
}

// CheckProfileConflict returns ErrProfileNameConflict if cfg already contains a profile
// matching name (case-insensitively) that points to a different (SSHHost, SSHPort, HostKeyFP).
func CheckProfileConflict(cfg *RemotesConfig, name, sshHost string, sshPort int, hostKeyFP string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	existing, exists := findProfileCaseInsensitive(cfg, name)
	if !exists {
		return nil
	}
	if sameRemoteEndpoint(existing, sshHost, sshPort, hostKeyFP) {
		return nil
	}
	return fmt.Errorf("%w: %q is already paired with %s", ErrProfileNameConflict, existing.Name, existing.SSHTarget())
}

// EnsureUniqueProfileName returns base if it does not collide with an existing profile
// in cfg or if the existing profile represents the same (SSHHost, SSHPort, HostKeyFP).
// Otherwise it appends a numeric suffix (-2, -3, ...) within the 64-character limit
// so auto-detected remote names can never silently hijack an existing saved Hub profile.
func EnsureUniqueProfileName(cfg *RemotesConfig, base, sshHost string, sshPort int, hostKeyFP string) string {
	base = strings.TrimSpace(SanitizeRemoteText(base))
	if !IsValidProfileName(base) {
		base = sanitizeProfileNameCandidate(base)
	}
	if !IsValidProfileName(base) {
		base = "vigil-hub"
	}
	if cfg == nil || len(cfg.Remotes) == 0 {
		return base
	}

	existing, exists := findProfileCaseInsensitive(cfg, base)
	if !exists {
		return base
	}
	if sameRemoteEndpoint(existing, sshHost, sshPort, hostKeyFP) {
		return existing.Name
	}

	for n := 2; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		maxPrefix := 64 - len(suffix)
		prefix := base
		if len(prefix) > maxPrefix {
			prefix = prefix[:maxPrefix]
		}
		cand := prefix + suffix
		if _, taken := findProfileCaseInsensitive(cfg, cand); !taken {
			return cand
		}
	}
}
