package policy

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	// Canonical allowlisted package/build cache subdirectories under /root/.cache
	// and /home/<user>/.cache. Runtime browser binaries (playwright, cypress) are
	// intentionally excluded because deleting them permanently breaks installed
	// browser runtimes.
	canonicalCacheSubdirs = []string{
		"go-build",
		"huggingface",
		"node-gyp",
		"npm",
		"pip",
		"pnpm",
		"torch",
		"uv",
		"yarn",
	}

	allowedCacheSubdirSet = map[string]struct{}{
		"pip":         {},
		"uv":          {},
		"npm":         {},
		"yarn":        {},
		"pnpm":        {},
		"go-build":    {},
		"huggingface": {},
		"torch":       {},
		"node-gyp":    {},
	}

	reValidLinuxUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

	deniedSecretExts = []string{
		".key",
		".pem",
		".p12",
		".pfx",
		".jks",
		".kdbx",
	}

	deniedPrivateSSHKeys = []string{
		"id_rsa",
		"id_ed25519",
		"id_ecdsa",
		"id_dsa",
	}
)

// IsDeniedSecretPath is the single source of truth reporting whether path points
// to a sensitive credential, shadow password database, vigil key/config path,
// process environment file, dotenv file, htpasswd file, keystore, or private SSH
// key (excluding .pub public keys).
func IsDeniedSecretPath(path string) bool {
	if strings.ContainsRune(path, 0) {
		return true
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false
	}

	clean := filepath.Clean(trimmed)
	lower := strings.ToLower(filepath.ToSlash(clean))

	switch lower {
	case "/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/master.passwd", "/etc/vigil":
		return true
	}
	if strings.HasPrefix(lower, "/etc/vigil/") {
		return true
	}
	if strings.HasPrefix(lower, "/proc/") && strings.HasSuffix(lower, "/environ") {
		return true
	}

	base := strings.ToLower(filepath.Base(clean))
	switch base {
	case "shadow", "gshadow", "shadow-", "gshadow-", "master.passwd", ".netrc", ".pgpass":
		return true
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") || strings.Contains(base, ".env.") {
		return true
	}
	if strings.Contains(base, "htpasswd") {
		return true
	}
	for _, ext := range deniedSecretExts {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	if strings.HasSuffix(base, "_key") {
		return true
	}
	for _, privKey := range deniedPrivateSSHKeys {
		if base == privKey {
			return true
		}
		if (strings.HasPrefix(base, privKey+".") || strings.HasPrefix(base, privKey+"_") || strings.HasPrefix(base, privKey+"-")) &&
			!strings.HasSuffix(base, ".pub") {
			return true
		}
	}
	return false
}

// IsValidLinuxUsername reports whether name is a valid POSIX/Linux username.
func IsValidLinuxUsername(name string) bool {
	return reValidLinuxUsername.MatchString(name)
}

// AllowedCacheSubdirs returns a freshly copied sorted list of canonical
// allowlisted cache subdirectories under /root/.cache and /home/<user>/.cache.
func AllowedCacheSubdirs() []string {
	return slices.Clone(canonicalCacheSubdirs)
}

// IsAllowedPkgCachePath strictly validates that raw refers to an allowlisted
// package/build cache directory under /root or /home/<valid_user> with no path
// traversal, NUL bytes, trailing slashes, or non-canonical path segments.
func IsAllowedPkgCachePath(raw string) (string, bool) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, "..") || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	clean := filepath.Clean(raw)
	if !filepath.IsAbs(clean) || clean != raw {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	allowed := false
	switch {
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".cache":
		_, allowed = allowedCacheSubdirSet[parts[2]]
	case len(parts) == 4 && parts[0] == "home" && IsValidLinuxUsername(parts[1]) && parts[2] == ".cache":
		_, allowed = allowedCacheSubdirSet[parts[3]]
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".npm" && parts[2] == "_cacache":
		allowed = true
	case len(parts) == 4 && parts[0] == "home" && IsValidLinuxUsername(parts[1]) && parts[2] == ".npm" && parts[3] == "_cacache":
		allowed = true
	case len(parts) == 5 && parts[0] == "root" && parts[1] == "go" && parts[2] == "pkg" && parts[3] == "mod" && parts[4] == "cache":
		allowed = true
	case len(parts) == 6 && parts[0] == "home" && IsValidLinuxUsername(parts[1]) && parts[2] == "go" && parts[3] == "pkg" && parts[4] == "mod" && parts[5] == "cache":
		allowed = true
	}
	if !allowed {
		return "", false
	}
	return clean, true
}
