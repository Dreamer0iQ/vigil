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

// EnsureCLocaleEnv builds a clean process environment from baseEnv and extraEnv
// while guaranteeing LC_ALL=C (and stripping any existing LC_ALL or LANGUAGE
// overrides so command output stays deterministic across host locales).
func EnsureCLocaleEnv(baseEnv, extraEnv []string) ([]string, error) {
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	out := make([]string, 0, len(baseEnv)+len(extraEnv)+1)
	for _, kv := range baseEnv {
		if isLocaleOverride(kv) {
			continue
		}
		out = append(out, kv)
	}
	for _, kv := range extraEnv {
		if strings.ContainsRune(kv, 0) {
			return nil, fmt.Errorf("%w: NUL byte in env entry", ErrInvalidArg)
		}
		k, _, hasEq := strings.Cut(kv, "=")
		if !hasEq || strings.TrimSpace(k) == "" || strings.ContainsAny(k, " \t\r\n") {
			return nil, fmt.Errorf("%w: malformed env entry %q", ErrInvalidArg, kv)
		}
		if isLocaleOverride(kv) {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "LC_ALL=C")
	return out, nil
}

func isLocaleOverride(kv string) bool {
	return strings.HasPrefix(kv, "LC_ALL=") || strings.HasPrefix(kv, "LANGUAGE=")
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

// CommandContextWithEnv constructs an *exec.Cmd with extra environment entries
// while enforcing allowlist validation, shell prohibition, and LC_ALL=C.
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
	cmd := exec.CommandContext(ctx, name, args...)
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
