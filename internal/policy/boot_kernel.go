package policy

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/execsafe"
)

const defaultBootFilesQueryTimeout = 10 * time.Second

// BootFilesRunner executes a package-manager file-listing command under LC_ALL=C.
type BootFilesRunner func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)

var (
	bootFilesAllowlist = []string{"dpkg-query", "rpm", "apk"}
	bootFilesRunnerMu  sync.RWMutex
	bootFilesRunnerFn  BootFilesRunner = defaultBootFilesRunner
)

func defaultBootFilesRunner(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	return execsafe.RunWithEnv(ctx, bootFilesAllowlist, env, name, args...)
}

// SetBootFilesRunner overrides the command runner used by PackageOwnsBootFiles
// (primarily for unit tests) and returns a restore function.
func SetBootFilesRunner(fn BootFilesRunner) func() {
	bootFilesRunnerMu.Lock()
	prev := bootFilesRunnerFn
	if fn == nil {
		bootFilesRunnerFn = defaultBootFilesRunner
	} else {
		bootFilesRunnerFn = fn
	}
	bootFilesRunnerMu.Unlock()
	return func() {
		bootFilesRunnerMu.Lock()
		bootFilesRunnerFn = prev
		bootFilesRunnerMu.Unlock()
	}
}

func getBootFilesRunner() BootFilesRunner {
	bootFilesRunnerMu.RLock()
	fn := bootFilesRunnerFn
	bootFilesRunnerMu.RUnlock()
	if fn == nil {
		return defaultBootFilesRunner
	}
	return fn
}

// PackageOwnsBootFiles queries the host package manager (dpkg-query -L, rpm -ql,
// or apk info -L using "--" separator and LC_ALL=C) to report whether pkg owns
// any file path beneath /boot/.
func PackageOwnsBootFiles(ctx context.Context, mgr, pkg string) (bool, error) {
	trimmedPkg := strings.TrimSpace(pkg)
	if !IsValidPackageName(trimmedPkg) {
		return false, fmt.Errorf("policy: invalid package name %q", pkg)
	}

	var (
		bin         string
		args        []string
		relativeAPK bool
	)
	switch strings.ToLower(strings.TrimSpace(mgr)) {
	case "apt", "apt-get", "dpkg", "dpkg-query":
		bin = "dpkg-query"
		args = execsafe.WithEndOfOptions([]string{"-L"}, trimmedPkg)
	case "dnf", "yum", "rpm":
		bin = "rpm"
		args = execsafe.WithEndOfOptions([]string{"-ql"}, trimmedPkg)
	case "apk":
		bin = "apk"
		args = execsafe.WithEndOfOptions([]string{"info", "-L"}, trimmedPkg)
		relativeAPK = true
	default:
		return false, fmt.Errorf("policy: unsupported package manager %q", mgr)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultBootFilesQueryTimeout)
		defer cancel()
	}

	runner := getBootFilesRunner()
	out, err := runner(ctx, []string{"LC_ALL=C"}, bin, args...)
	if err != nil {
		return false, fmt.Errorf("policy: query boot files for %s via %s: %w", trimmedPkg, bin, err)
	}
	return outputOwnsBootFiles(string(out), relativeAPK), nil
}

func outputOwnsBootFiles(raw string, allowRelative bool) bool {
	for _, line := range strings.Split(raw, "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		// Skip apk header lines ("<pkg>-<ver> contains:") and rpm empty markers ("(contains no files)").
		if strings.HasSuffix(p, " contains:") || strings.HasPrefix(p, "(contains no files)") {
			continue
		}
		if allowRelative && !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !strings.HasPrefix(p, "/") {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(p))
		if strings.HasPrefix(clean, "/boot/") {
			return true
		}
	}
	return false
}
