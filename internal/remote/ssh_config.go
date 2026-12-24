package remote

import (
	"bufio"
	"io"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// HostSourceSSHConfig indicates a host discovered from ~/.ssh/config.
	HostSourceSSHConfig = "ssh_config"
	// HostSourceKnownHosts indicates a host discovered from ~/.ssh/known_hosts.
	HostSourceKnownHosts = "known_hosts"
)

// DiscoveredHost describes an SSH host entry parsed from ~/.ssh/config or ~/.ssh/known_hosts.
type DiscoveredHost struct {
	Alias         string   `json:"alias"`
	HostName      string   `json:"host_name"`
	User          string   `json:"user,omitempty"`
	Port          int      `json:"port,omitempty"`
	IdentityFiles []string `json:"identity_files,omitempty"`
	ProxyJump     string   `json:"proxy_jump,omitempty"`
	Source        string   `json:"source"`
}

// Target returns a displayable "[user@]host[:port]" representation of the host.
func (h DiscoveredHost) Target() string {
	host := strings.TrimSpace(h.HostName)
	if host == "" {
		host = strings.TrimSpace(h.Alias)
	}
	if host == "" {
		return ""
	}
	port := h.Port
	if port <= 0 {
		port = DefaultSSHPort
	}
	dst := host
	if port != DefaultSSHPort {
		dst = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if u := strings.TrimSpace(h.User); u != "" {
		return u + "@" + dst
	}
	return dst
}

type sshConfigStanza struct {
	patterns      []string
	hostName      string
	user          string
	port          int
	identityFiles []string
	proxyJump     string
	implicit      bool
}

// ParseSSHConfig parses an OpenSSH client config stream and returns all concrete
// (non-wildcard) Host entries with inherited defaults from matching wildcard stanzas.
func ParseSSHConfig(r io.Reader) []DiscoveredHost {
	stanzas := parseSSHConfigStanzas(r, "", 0, nil, nil)
	return materializeConcreteHosts(stanzas)
}

// ParseKnownHosts parses an OpenSSH known_hosts stream and returns unhashed,
// non-wildcard, non-revoked host entries.
func ParseKnownHosts(r io.Reader) []DiscoveredHost {
	if r == nil {
		return nil
	}
	var out []DiscoveredHost
	seen := make(map[string]struct{})

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		hostField := fields[0]
		if strings.HasPrefix(hostField, "@") {
			// Skip @cert-authority and @revoked markers.
			continue
		}
		for _, entry := range strings.Split(hostField, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" || strings.HasPrefix(entry, "|") || hasSSHWildcard(entry) || strings.HasPrefix(entry, "!") {
				continue
			}
			host, port := parseKnownHostPattern(entry)
			if host == "" || hasSSHWildcard(host) {
				continue
			}
			key := strings.ToLower(host) + ":" + strconv.Itoa(port)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			alias := host
			if port != DefaultSSHPort {
				alias = net.JoinHostPort(host, strconv.Itoa(port))
			}
			out = append(out, DiscoveredHost{
				Alias:    alias,
				HostName: host,
				Port:     port,
				Source:   HostSourceKnownHosts,
			})
		}
	}
	return out
}

// DiscoverSSHHosts returns SSH hosts discovered from ~/.ssh/config (including Include files)
// followed by deduplicated unhashed entries from ~/.ssh/known_hosts.
func DiscoverSSHHosts() []DiscoveredHost {
	stanzas := loadUserSSHConfigStanzas()
	cfgHosts := materializeConcreteHosts(stanzas)

	seenAlias := make(map[string]struct{}, len(cfgHosts))
	seenEndpoint := make(map[string]struct{}, len(cfgHosts))
	out := make([]DiscoveredHost, 0, len(cfgHosts))

	for _, h := range cfgHosts {
		out = append(out, h)
		if h.Alias != "" {
			seenAlias[strings.ToLower(h.Alias)] = struct{}{}
		}
		port := h.Port
		if port <= 0 {
			port = DefaultSSHPort
		}
		if h.HostName != "" {
			seenEndpoint[strings.ToLower(h.HostName)+":"+strconv.Itoa(port)] = struct{}{}
		}
	}

	khPath := defaultKnownHostsPath()
	if f, err := os.Open(khPath); err == nil {
		defer f.Close()
		for _, kh := range ParseKnownHosts(f) {
			port := kh.Port
			if port <= 0 {
				port = DefaultSSHPort
			}
			epKey := strings.ToLower(kh.HostName) + ":" + strconv.Itoa(port)
			if _, ok := seenEndpoint[epKey]; ok {
				continue
			}
			if _, ok := seenAlias[strings.ToLower(kh.Alias)]; ok {
				continue
			}
			seenEndpoint[epKey] = struct{}{}
			out = append(out, kh)
		}
	}
	return out
}

// ResolveSSHHost parses an SSH target ("alias", "user@host", "user@host:port",
// "host:port", or "ssh://user@host:port") and enriches it using ~/.ssh/config.
func ResolveSSHHost(target string) DiscoveredHost {
	return resolveSSHHostWithStanzas(target, loadUserSSHConfigStanzas())
}

func resolveSSHHostWithStanzas(target string, stanzas []sshConfigStanza) DiscoveredHost {
	explicitUser, rawHost, explicitPort := splitSSHTarget(target)
	if rawHost == "" {
		return DiscoveredHost{Port: DefaultSSHPort}
	}

	resolved, matchedConcrete := applyStanzas(rawHost, stanzas)

	if matchedConcrete {
		resolved.Alias = rawHost
		resolved.Source = HostSourceSSHConfig
	}
	if resolved.HostName == "" {
		resolved.HostName = rawHost
	}
	if explicitUser != "" {
		resolved.User = explicitUser
	}
	if resolved.User == "" {
		resolved.User = currentUsername()
	}
	if explicitPort > 0 {
		resolved.Port = explicitPort
	}
	if resolved.Port <= 0 {
		resolved.Port = DefaultSSHPort
	}
	// Expand any OpenSSH tokens left in HostName or IdentityFiles now that User/Port are known.
	resolved.HostName = expandSSHTokens(resolved.HostName, rawHost, resolved.HostName, resolved.User, resolved.Port)
	for i, id := range resolved.IdentityFiles {
		resolved.IdentityFiles[i] = expandTilde(expandSSHTokens(id, rawHost, resolved.HostName, resolved.User, resolved.Port))
	}
	resolved.IdentityFiles = dedupeStrings(resolved.IdentityFiles)
	return resolved
}

func loadUserSSHConfigStanzas() []sshConfigStanza {
	dir := userSSHDir()
	if dir == "" {
		return nil
	}
	cfgPath := filepath.Join(dir, "config")
	visited := make(map[string]struct{})
	filesRead := 0
	return parseSSHConfigFile(cfgPath, dir, 0, visited, &filesRead)
}

func parseSSHConfigFile(path, baseDir string, depth int, visited map[string]struct{}, filesRead *int) []sshConfigStanza {
	const (
		maxIncludeDepth = 4
		maxIncludeFiles = 64
	)
	if depth > maxIncludeDepth {
		return nil
	}
	if filesRead != nil {
		if *filesRead >= maxIncludeFiles {
			return nil
		}
		*filesRead++
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = filepath.Clean(path)
	}
	if visited != nil {
		if _, active := visited[absPath]; active {
			return nil
		}
		visited[absPath] = struct{}{}
		defer delete(visited, absPath)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseSSHConfigStanzas(f, baseDir, depth, visited, filesRead)
}

func parseSSHConfigStanzas(r io.Reader, baseDir string, depth int, visited map[string]struct{}, filesRead *int) []sshConfigStanza {
	if r == nil {
		return nil
	}
	var stanzas []sshConfigStanza
	var cur *sshConfigStanza
	inMatchBlock := false

	flush := func() {
		if cur != nil {
			stanzas = append(stanzas, *cur)
			cur = nil
		}
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := splitSSHConfigLine(line)
		if key == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "include":
			if inMatchBlock {
				continue
			}
			if baseDir == "" {
				continue
			}
			var enclosingPatterns []string
			enclosingImplicit := false
			if cur != nil {
				enclosingPatterns = append([]string(nil), cur.patterns...)
				enclosingImplicit = cur.implicit
				flush()
			}
			for _, pat := range splitSSHArgs(val) {
				pat = expandTilde(pat)
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(baseDir, pat)
				}
				matches, err := filepath.Glob(pat)
				if err != nil {
					continue
				}
				for _, m := range matches {
					info, statErr := os.Stat(m)
					if statErr != nil || info.IsDir() {
						continue
					}
					included := parseSSHConfigFile(m, baseDir, depth+1, visited, filesRead)
					if len(enclosingPatterns) > 0 && !enclosingImplicit {
						for i := range included {
							if included[i].implicit {
								included[i].patterns = append([]string(nil), enclosingPatterns...)
								included[i].implicit = false
							}
						}
					}
					stanzas = append(stanzas, included...)
				}
			}
			if len(enclosingPatterns) > 0 {
				cur = &sshConfigStanza{
					patterns: enclosingPatterns,
					implicit: enclosingImplicit,
				}
			}
		case "host":
			flush()
			inMatchBlock = false
			patterns := splitSSHArgs(val)
			if len(patterns) > 0 {
				cur = &sshConfigStanza{patterns: patterns}
			}
		case "match":
			flush()
			inMatchBlock = true
		default:
			if inMatchBlock {
				continue
			}
			if cur == nil {
				// Directives before the first Host block apply to all hosts (OpenSSH behavior).
				cur = &sshConfigStanza{patterns: []string{"*"}, implicit: true}
			}
			val = unquoteSSHValue(val)
			switch strings.ToLower(key) {
			case "hostname":
				if cur.hostName == "" {
					cur.hostName = val
				}
			case "user":
				if cur.user == "" {
					cur.user = val
				}
			case "port":
				if cur.port == 0 {
					if p, err := strconv.Atoi(val); err == nil && p >= 1 && p <= 65535 {
						cur.port = p
					}
				}
			case "identityfile":
				if val != "" {
					cur.identityFiles = append(cur.identityFiles, val)
				}
			case "proxyjump":
				if cur.proxyJump == "" {
					cur.proxyJump = val
				}
			}
		}
	}
	flush()
	return stanzas
}

func materializeConcreteHosts(stanzas []sshConfigStanza) []DiscoveredHost {
	var aliases []string
	seen := make(map[string]struct{})
	for _, st := range stanzas {
		for _, pat := range st.patterns {
			if pat == "" || strings.HasPrefix(pat, "!") || hasSSHWildcard(pat) {
				continue
			}
			lower := strings.ToLower(pat)
			if _, ok := seen[lower]; ok {
				continue
			}
			seen[lower] = struct{}{}
			aliases = append(aliases, pat)
		}
	}

	out := make([]DiscoveredHost, 0, len(aliases))
	for _, alias := range aliases {
		h, _ := applyStanzas(alias, stanzas)
		h.Alias = alias
		if h.HostName == "" {
			h.HostName = alias
		}
		if h.Port <= 0 {
			h.Port = DefaultSSHPort
		}
		h.HostName = expandSSHTokens(h.HostName, alias, h.HostName, h.User, h.Port)
		for i, id := range h.IdentityFiles {
			h.IdentityFiles[i] = expandTilde(expandSSHTokens(id, alias, h.HostName, h.User, h.Port))
		}
		h.IdentityFiles = dedupeStrings(h.IdentityFiles)
		h.Source = HostSourceSSHConfig
		out = append(out, h)
	}
	return out
}

func applyStanzas(host string, stanzas []sshConfigStanza) (DiscoveredHost, bool) {
	var h DiscoveredHost
	matchedConcrete := false

	for _, st := range stanzas {
		matched, concrete := matchSSHPatterns(host, st.patterns)
		if !matched {
			continue
		}
		if concrete {
			matchedConcrete = true
		}
		if h.HostName == "" && st.hostName != "" {
			h.HostName = st.hostName
		}
		if h.User == "" && st.user != "" {
			h.User = st.user
		}
		if h.Port == 0 && st.port > 0 {
			h.Port = st.port
		}
		if h.ProxyJump == "" && st.proxyJump != "" {
			if strings.EqualFold(st.proxyJump, "none") {
				h.ProxyJump = "none"
			} else {
				h.ProxyJump = st.proxyJump
			}
		}
		h.IdentityFiles = append(h.IdentityFiles, st.identityFiles...)
	}
	if strings.EqualFold(h.ProxyJump, "none") {
		h.ProxyJump = ""
	}
	return h, matchedConcrete
}

// matchSSHPatterns implements OpenSSH Host pattern matching:
// any negated pattern (!pat) that matches excludes the host; otherwise at least
// one positive pattern must match.
func matchSSHPatterns(host string, patterns []string) (matched bool, concrete bool) {
	positive := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "!") {
			if sshWildcardMatch(pat[1:], host) {
				return false, false
			}
			continue
		}
		if sshWildcardMatch(pat, host) {
			positive = true
			if !hasSSHWildcard(pat) {
				concrete = true
			}
		}
	}
	return positive, concrete
}

func hasSSHWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}

// sshWildcardMatch matches OpenSSH '*' (any sequence) and '?' (single rune) wildcards.
func sshWildcardMatch(pattern, s string) bool {
	p := []rune(pattern)
	t := []rune(s)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0

	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func splitSSHConfigLine(line string) (string, string) {
	// Strip inline comments outside quotes.
	line = stripInlineSSHComment(line)
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	idx := strings.IndexAny(line, " \t=")
	if idx < 0 {
		return line, ""
	}
	key := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(line[idx:])
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimSpace(rest[1:])
	}
	return key, rest
}

func stripInlineSSHComment(s string) string {
	inQuotes := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuotes = !inQuotes
		case '#':
			if !inQuotes {
				return s[:i]
			}
		}
	}
	return s
}

func splitSSHArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"':
			inQuotes = !inQuotes
			hasToken = true
		case !inQuotes && (ch == ' ' || ch == '\t'):
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

func unquoteSSHValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func parseKnownHostPattern(entry string) (host string, port int) {
	port = DefaultSSHPort
	if strings.HasPrefix(entry, "[") {
		if h, pStr, err := net.SplitHostPort(entry); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
				return strings.Trim(h, "[]"), p
			}
		}
		return strings.Trim(entry, "[]"), port
	}
	return entry, port
}

func splitSSHTarget(target string) (sshUser, host string, port int) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", "", 0
	}
	if strings.HasPrefix(strings.ToLower(t), "ssh://") {
		if u, err := url.Parse(t); err == nil {
			if u.User != nil {
				sshUser = u.User.Username()
			}
			host = u.Hostname()
			if pStr := u.Port(); pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
					port = p
				}
			}
			return sshUser, host, port
		}
	}

	if at := strings.LastIndex(t, "@"); at >= 0 {
		sshUser = strings.TrimSpace(t[:at])
		t = strings.TrimSpace(t[at+1:])
	}

	// Bracketed IPv6 or host:port.
	if strings.HasPrefix(t, "[") {
		if h, pStr, err := net.SplitHostPort(t); err == nil {
			host = h
			if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
				port = p
			}
			return sshUser, host, port
		}
		return sshUser, strings.Trim(t, "[]"), 0
	}

	// Only split host:port when there is a single colon (to avoid splitting bare IPv6 literals).
	if strings.Count(t, ":") == 1 {
		if h, pStr, err := net.SplitHostPort(t); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
				return sshUser, h, p
			}
		}
	}
	return sshUser, t, 0
}

func expandSSHTokens(s, alias, host, remoteUser string, port int) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if port <= 0 {
		port = DefaultSSHPort
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) {
			i++
			switch s[i] {
			case '%':
				b.WriteByte('%')
			case 'h':
				b.WriteString(host)
			case 'n':
				b.WriteString(alias)
			case 'r':
				b.WriteString(remoteUser)
			case 'p':
				b.WriteString(strconv.Itoa(port))
			default:
				b.WriteByte('%')
				b.WriteByte(s[i])
			}
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func userSSHDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".ssh")
}

func defaultKnownHostsPath() string {
	dir := userSSHDir()
	if dir == "" {
		return filepath.Join(".ssh", "known_hosts")
	}
	return filepath.Join(dir, "known_hosts")
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		name := strings.TrimSpace(u.Username)
		// Strip Windows DOMAIN\ prefix when present.
		if idx := strings.LastIndex(name, `\`); idx >= 0 && idx+1 < len(name) {
			name = name[idx+1:]
		}
		if name != "" {
			return name
		}
	}
	for _, env := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	return "root"
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
