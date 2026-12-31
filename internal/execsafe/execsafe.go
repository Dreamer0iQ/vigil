// Package execsafe provides centralized, hardened command execution helpers
// that enforce LC_ALL=C, prohibit shell interpreters, require non-empty binary
// allowlists, and provide explicit "--" end-of-options argument construction.
package execsafe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const defaultRunTimeout = 30 * time.Second

var (
	// ErrEmptyAllowlist is returned when no permitted binaries are provided.
	ErrEmptyAllowlist = errors.New("execsafe: binary allowlist must be non-empty")
	// ErrEmptyBinary is returned when the requested binary name is empty or malformed.
	ErrEmptyBinary = errors.New("execsafe: binary name is empty or invalid")
	// ErrShellDisallowed is returned when a shell interpreter is requested.
	ErrShellDisallowed = errors.New("execsafe: shell interpreters are forbidden")
	// ErrBinaryNotAllowed is returned when the binary is not present in the allowlist.
	ErrBinaryNotAllowed = errors.New("execsafe: binary is not in allowlist")
	// ErrInvalidArg is returned when an argument or environment variable contains invalid characters (e.g. NUL).
	ErrInvalidArg = errors.New("execsafe: invalid argument or environment entry")
)

var disallowedShells = map[string]struct{}{
	"sh":             {},
	"bash":           {},
	"zsh":            {},
	"dash":           {},
	"ash":            {},
	"ksh":            {},
	"csh":            {},
	"tcsh":           {},
	"fish":           {},
	"cmd":            {},
	"cmd.exe":        {},
	"powershell":     {},
	"powershell.exe": {},
	"pwsh":           {},
	"pwsh.exe":       {},
}

// IsDisallowedShell reports whether name refers to a prohibited shell interpreter.
func IsDisallowedShell(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(trimmed))
	_, blocked := disallowedShells[base]
	return blocked
}

// ValidateBinary validates that allowlist is non-empty, name is well-formed,
// name is not a disallowed shell interpreter, and name exactly matches an
// allowed entry in allowlist.
func ValidateBinary(name string, allowlist []string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name {
		return fmt.Errorf("%w: %q", ErrEmptyBinary, name)
	}
	if strings.ContainsRune(trimmed, 0) || strings.ContainsAny(trimmed, " \t\r\n;|&`$()<>") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("%w: %q", ErrEmptyBinary, name)
	}
	if IsDisallowedShell(trimmed) {
		return fmt.Errorf("%w: %q", ErrShellDisallowed, name)
	}

	validEntries := 0
	matched := false
	for _, entry := range allowlist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		validEntries++
		if e == trimmed {
			matched = true
		}
	}
	if validEntries == 0 {
		return ErrEmptyAllowlist
	}
	if !matched {
		return fmt.Errorf("%w: %q", ErrBinaryNotAllowed, name)
	}
	return nil
}

// WithEndOfOptions returns a fresh argument slice consisting of prefixArgs,
// an explicit "--" end-of-options separator (unless prefixArgs already ends
// with "--"), and operands. Positional operands can never be parsed as flags.
func WithEndOfOptions(prefixArgs []string, operands ...string) []string {
	out := make([]string, 0, len(prefixArgs)+1+len(operands))
	out = append(out, prefixArgs...)
	if len(out) == 0 || out[len(out)-1] != "--" {
		out = append(out, "--")
	}
	out = append(out, operands...)
	return out
}

const unixDefaultSafePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

var (
	defaultSafePath = platformDefaultSafePath()

	safePathDirs = map[string]struct{}{
		"/usr/local/sbin": {},
		"/usr/local/bin":  {},
		"/usr/sbin":       {},
		"/usr/bin":        {},
		"/sbin":           {},
		"/bin":            {},
	}

	darwinSafePathDirs = map[string]struct{}{
		"/opt/homebrew/bin":  {},
		"/opt/homebrew/sbin": {},
	}

	dangerousEnvKeys = map[string]struct{}{
		"LD_PRELOAD":      {},
		"LD_LIBRARY_PATH": {},
		"LD_AUDIT":        {},
		"LD_DEBUG":        {},
		"LD_DYNAMIC_WEAK": {},
		"GCONV_PATH":      {},
		"LOCPATH":         {},
		"HOSTALIASES":     {},
		"BASH_ENV":        {},
		"ENV":             {},
		"CDPATH":          {},
		"GLOBIGNORE":      {},
		"IFS":             {},
		"PROMPT_COMMAND":  {},
		"SHELLOPTS":       {},
		"BASHOPTS":        {},
		"ZDOTDIR":         {},
		"PERL5OPT":        {},
		"PERL5LIB":        {},
		"PYTHONSTARTUP":   {},
		"PYTHONPATH":      {},
		"RUBYOPT":         {},
		"NODE_OPTIONS":    {},
		"HTTP_PROXY":      {},
		"HTTPS_PROXY":     {},
		"ALL_PROXY":       {},
		"NO_PROXY":        {},
	}
)

func isDangerousEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") || strings.HasPrefix(upper, "BASH_FUNC_") {
		return true
	}
	_, blocked := dangerousEnvKeys[upper]
	return blocked
}

func platformDefaultSafePath() string {
	switch runtime.GOOS {
	case "darwin":
		return unixDefaultSafePath + ":/opt/homebrew/bin:/opt/homebrew/sbin"
	case "windows":
		return buildDefaultWindowsSafePath()
	default:
		return unixDefaultSafePath
	}
}

func buildDefaultWindowsSafePath() string {
	winRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winRoot == "" {
		winRoot = strings.TrimSpace(os.Getenv("WINDIR"))
	}
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	winRoot = strings.TrimRight(strings.ReplaceAll(winRoot, "/", `\`), `\`)
	dirs := []string{
		winRoot + `\System32`,
		winRoot,
		winRoot + `\System32\Wbem`,
		winRoot + `\System32\WindowsPowerShell\v1.0`,
	}
	var valid []string
	for _, d := range dirs {
		if isSafeWindowsPathSegment(d, "", "") {
			valid = append(valid, d)
		}
	}
	if len(valid) == 0 {
		return `C:\Windows\System32;C:\Windows`
	}
	return strings.Join(valid, ";")
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func normalizeWindowsCmpPath(raw string) string {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "/", `\`))
	if len(norm) > 3 {
		norm = strings.TrimRight(norm, `\`)
	}
	return norm
}

func isWindowsSubpathOrEqual(normSeg, normDir string) bool {
	if normDir == "" {
		return false
	}
	if normSeg == normDir {
		return true
	}
	if strings.HasSuffix(normDir, `\`) {
		return strings.HasPrefix(normSeg, normDir)
	}
	return strings.HasPrefix(normSeg, normDir+`\`)
}

func isSafeWindowsPathSegment(seg, tempDir, tmpDir string) bool {
	if seg == "" || strings.TrimSpace(seg) != seg {
		return false
	}
	if strings.ContainsRune(seg, 0) || strings.Contains(seg, "..") || strings.ContainsRune(seg, '/') {
		return false
	}
	if strings.HasPrefix(seg, `\\`) {
		return false
	}
	if len(seg) < 3 || !isASCIIAlpha(seg[0]) || seg[1] != ':' || seg[2] != '\\' {
		return false
	}
	rest := seg[3:]
	if rest != "" {
		if strings.HasSuffix(rest, `\`) {
			return false
		}
		for _, part := range strings.Split(rest, `\`) {
			if part == "" || part == "." || part == ".." {
				return false
			}
		}
	}
	norm := normalizeWindowsCmpPath(seg)
	for _, blocked := range []string{tempDir, tmpDir, `c:\temp`, `c:\tmp`, `c:\windows\temp`} {
		if isWindowsSubpathOrEqual(norm, normalizeWindowsCmpPath(blocked)) {
			return false
		}
	}
	return !strings.Contains(norm, `\appdata\local\temp`)
}

func isSafePathSegment(seg string) bool {
	return isSafePathSegmentForOS(runtime.GOOS, seg, os.Getenv("TEMP"), os.Getenv("TMP"))
}

func isSafePathSegmentForOS(goos, seg, winTemp, winTmp string) bool {
	if goos == "windows" {
		return isSafeWindowsPathSegment(seg, winTemp, winTmp)
	}
	if seg == "" || strings.TrimSpace(seg) != seg {
		return false
	}
	if strings.ContainsRune(seg, 0) || strings.Contains(seg, "..") {
		return false
	}
	if !strings.HasPrefix(seg, "/") || filepath.Clean(seg) != seg {
		return false
	}
	if _, ok := safePathDirs[seg]; ok {
		return true
	}
	if goos == "darwin" {
		_, ok := darwinSafePathDirs[seg]
		return ok
	}
	return false
}

func sanitizePathValue(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return defaultSafePath
	}
	parts := strings.Split(raw, string(os.PathListSeparator))
	clean := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, seg := range parts {
		if !isSafePathSegment(seg) {
			continue
		}
		if _, dup := seen[seg]; dup {
			continue
		}
		seen[seg] = struct{}{}
		clean = append(clean, seg)
	}
	if len(clean) == 0 {
		return defaultSafePath
	}
	return strings.Join(clean, string(os.PathListSeparator))
}

func isStrictlySafePathValue(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	parts := strings.Split(raw, string(os.PathListSeparator))
	if len(parts) == 0 {
		return false
	}
	for _, seg := range parts {
		if !isSafePathSegment(seg) {
			return false
		}
	}
	return true
}

// SanitizeEnv returns a hardened copy of baseEnv (defaulting to os.Environ()
// when baseEnv is nil) with dangerous dynamic-linker, shell, interpreter, and
// proxy variables stripped case-insensitively, malformed/NUL entries removed,
// and PATH restricted to safe standard root system directories.
func SanitizeEnv(baseEnv []string) []string {
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	out := make([]string, 0, len(baseEnv)+1)
	var rawPath string
	hasPath := false
	for _, kv := range baseEnv {
		if strings.ContainsRune(kv, 0) {
			continue
		}
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq || strings.TrimSpace(k) == "" || strings.ContainsAny(k, " \t\r\n") {
			continue
		}
		if isDangerousEnvKey(k) {
			continue
		}
		if strings.EqualFold(k, "PATH") {
			if k == "PATH" || !hasPath {
				rawPath = v
				hasPath = true
			}
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "PATH="+sanitizePathValue(rawPath))
	return out
}

// EnsureCLocaleEnv builds a hardened process environment from baseEnv and
// extraEnv by stripping dangerous inherited loader/shell/interpreter/proxy
// variables, enforcing a safe standard system PATH, rejecting dangerous or
// malformed extraEnv keys, and guaranteeing LC_ALL=C (stripping any existing
// LC_ALL or LANGUAGE overrides so command output stays deterministic).
func EnsureCLocaleEnv(baseEnv, extraEnv []string) ([]string, error) {
	sanitized := SanitizeEnv(baseEnv)
	out := make([]string, 0, len(sanitized)+len(extraEnv)+1)
	pathIdx := -1
	for _, kv := range sanitized {
		if isLocaleOverride(kv) {
			continue
		}
		if strings.HasPrefix(kv, "PATH=") {
			pathIdx = len(out)
		}
		out = append(out, kv)
	}
	for _, kv := range extraEnv {
		if strings.ContainsRune(kv, 0) {
			return nil, fmt.Errorf("%w: NUL byte in env entry", ErrInvalidArg)
		}
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq || strings.TrimSpace(k) == "" || strings.ContainsAny(k, " \t\r\n") {
			return nil, fmt.Errorf("%w: malformed env entry %q", ErrInvalidArg, kv)
		}
		if isDangerousEnvKey(k) {
			return nil, fmt.Errorf("%w: forbidden env key %q", ErrInvalidArg, k)
		}
		if isLocaleOverride(kv) {
			continue
		}
		if strings.EqualFold(k, "PATH") {
			if !isStrictlySafePathValue(v) {
				return nil, fmt.Errorf("%w: unsafe PATH in extraEnv %q", ErrInvalidArg, v)
			}
			cleanPath := "PATH=" + sanitizePathValue(v)
			if pathIdx >= 0 {
				out[pathIdx] = cleanPath
			} else {
				pathIdx = len(out)
				out = append(out, cleanPath)
			}
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "LC_ALL=C")
	return out, nil
}

func isLocaleOverride(kv string) bool {
	k, _, hasEq := strings.Cut(kv, "=")
	if !hasEq {
		return false
	}
	return strings.EqualFold(k, "LC_ALL") || strings.EqualFold(k, "LANGUAGE")
}

func validateArgs(args []string) error {
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("%w: NUL byte in argument", ErrInvalidArg)
		}
	}
	return nil
}

// CommandContext constructs an *exec.Cmd enforcing allowlist validation,
// shell prohibition, NUL-free arguments, and LC_ALL=C environment isolation.
func CommandContext(ctx context.Context, allowlist []string, name string, args ...string) (*exec.Cmd, error) {
	return CommandContextWithEnv(ctx, allowlist, nil, name, args...)
}

func isExecutableFile(fi os.FileInfo) bool {
	if fi == nil || fi.IsDir() || !fi.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return fi.Mode().Perm()&0o111 != 0
}

func extractPathFromEnv(env []string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "PATH" {
			return v
		}
	}
	return defaultSafePath
}

func resolveInSafePath(name, pathVal string) (string, error) {
	if strings.TrimSpace(pathVal) == "" {
		pathVal = defaultSafePath
	}
	for _, dir := range filepath.SplitList(pathVal) {
		if !isSafePathSegment(dir) {
			continue
		}
		candidates := []string{filepath.Join(dir, name)}
		if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
			candidates = append(candidates, filepath.Join(dir, name+".exe"))
		}
		for _, cand := range candidates {
			fi, err := os.Stat(cand)
			if err != nil {
				continue
			}
			if isExecutableFile(fi) {
				return cand, nil
			}
		}
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

// LookPath resolves a bare binary name strictly against the sanitized system
// PATH (ignoring relative, temp, user-writable, or non-standard PATH entries).
// Returns an error wrapping exec.ErrNotFound if no matching executable exists
// in safe standard root directories.
func LookPath(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name || strings.ContainsRune(trimmed, 0) ||
		strings.ContainsAny(trimmed, " \t\r\n;|&`$()<>") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: %q", ErrEmptyBinary, name)
	}
	if IsDisallowedShell(trimmed) {
		return "", fmt.Errorf("%w: %q", ErrShellDisallowed, name)
	}
	if filepath.IsAbs(trimmed) || strings.ContainsRune(trimmed, filepath.Separator) || strings.ContainsRune(trimmed, '/') {
		return "", fmt.Errorf("%w: LookPath requires bare binary name: %q", ErrEmptyBinary, name)
	}
	return resolveInSafePath(trimmed, sanitizePathValue(os.Getenv("PATH")))
}

// CommandContextWithEnv constructs an *exec.Cmd with extra environment entries
// while enforcing allowlist validation, shell prohibition, strict sanitized-PATH
// resolution for bare binary names, and LC_ALL=C.
func CommandContextWithEnv(ctx context.Context, allowlist []string, extraEnv []string, name string, args ...string) (*exec.Cmd, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateBinary(name, allowlist); err != nil {
		return nil, err
	}
	if err := validateArgs(args); err != nil {
		return nil, err
	}
	env, err := EnsureCLocaleEnv(os.Environ(), extraEnv)
	if err != nil {
		return nil, err
	}
	execTarget := name
	if !filepath.IsAbs(name) && !strings.ContainsRune(name, filepath.Separator) && !strings.ContainsRune(name, '/') {
		resolved, rErr := resolveInSafePath(name, extractPathFromEnv(env))
		if rErr != nil {
			return nil, rErr
		}
		execTarget = resolved
	}
	cmd := exec.CommandContext(ctx, execTarget, args...)
	cmd.Env = env
	return cmd, nil
}

// CommandContextPath constructs an *exec.Cmd for a verified absolute executable
// path (such as a newly staged binary self-check). It strictly requires binPath
// to be clean and absolute, rejects disallowed shell interpreters, NUL bytes,
// path traversal, and shell metacharacters, validates args, and enforces LC_ALL=C.
func CommandContextPath(ctx context.Context, extraEnv []string, binPath string, args ...string) (*exec.Cmd, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(binPath)
	if trimmed == "" || trimmed != binPath {
		return nil, fmt.Errorf("%w: %q", ErrEmptyBinary, binPath)
	}
	if strings.ContainsRune(trimmed, 0) || strings.ContainsAny(trimmed, "\t\r\n;|&`$()<>") || strings.Contains(trimmed, "..") {
		return nil, fmt.Errorf("%w: %q", ErrEmptyBinary, binPath)
	}
	if !filepath.IsAbs(trimmed) || filepath.Clean(trimmed) != trimmed {
		return nil, fmt.Errorf("%w: executable path must be clean and absolute: %q", ErrEmptyBinary, binPath)
	}
	base := filepath.Base(trimmed)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: %q", ErrEmptyBinary, binPath)
	}
	if IsDisallowedShell(trimmed) {
		return nil, fmt.Errorf("%w: %q", ErrShellDisallowed, binPath)
	}
	if err := validateArgs(args); err != nil {
		return nil, err
	}
	env, err := EnsureCLocaleEnv(os.Environ(), extraEnv)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, trimmed, args...)
	cmd.Env = env
	return cmd, nil
}

// Run validates and executes name with args under allowlist and LC_ALL=C,
// applying a bounded default timeout when ctx has no deadline.
func Run(ctx context.Context, allowlist []string, name string, args ...string) ([]byte, error) {
	return RunWithEnv(ctx, allowlist, nil, name, args...)
}

// RunWithEnv validates and executes name with args and extraEnv under allowlist
// and LC_ALL=C, applying a bounded default timeout when ctx has no deadline.
func RunWithEnv(ctx context.Context, allowlist []string, extraEnv []string, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultRunTimeout)
		defer cancel()
	}
	cmd, err := CommandContextWithEnv(ctx, allowlist, extraEnv, name, args...)
	if err != nil {
		return nil, err
	}
	return cmd.CombinedOutput()
}
