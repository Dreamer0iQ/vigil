package execsafe

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestValidateBinaryAndAllowlistEnforcement(t *testing.T) {
	// Empty / whitespace-only allowlists MUST fail closed.
	for _, al := range [][]string{nil, {}, {"", "   "}} {
		err := ValidateBinary("dpkg-query", al)
		if !errors.Is(err, ErrEmptyAllowlist) {
			t.Fatalf("ValidateBinary with empty allowlist %v = %v, want ErrEmptyAllowlist", al, err)
		}
	}

	// Shell interpreters MUST be rejected even if mistakenly listed in allowlist.
	for _, sh := range []string{"sh", "bash", "/bin/sh", "/usr/bin/bash", "zsh", "dash", "ash", "pwsh", "powershell", "cmd.exe"} {
		err := ValidateBinary(sh, []string{sh, "dpkg-query"})
		if !errors.Is(err, ErrShellDisallowed) {
			t.Fatalf("ValidateBinary(%q) = %v, want ErrShellDisallowed", sh, err)
		}
	}

	// Empty, whitespace-padded, traversal, and metacharacter binary names fail closed.
	for _, bad := range []string{"", "  ", " dpkg-query", "dpkg-query ", "../dpkg-query", "dpkg-query;id", "dpkg\x00query"} {
		err := ValidateBinary(bad, []string{"dpkg-query"})
		if !errors.Is(err, ErrEmptyBinary) {
			t.Fatalf("ValidateBinary(%q) = %v, want ErrEmptyBinary", bad, err)
		}
	}

	// Unlisted binary and path-prefixed mismatch fail closed.
	for _, unlisted := range []string{"curl", "/tmp/evil/dpkg-query"} {
		err := ValidateBinary(unlisted, []string{"dpkg-query", "rpm"})
		if !errors.Is(err, ErrBinaryNotAllowed) {
			t.Fatalf("ValidateBinary(%q) = %v, want ErrBinaryNotAllowed", unlisted, err)
		}
	}

	// Exact allowlist match succeeds.
	if err := ValidateBinary("dpkg-query", []string{"dpkg-query", "rpm", "apk"}); err != nil {
		t.Fatalf("ValidateBinary(dpkg-query) unexpected error: %v", err)
	}
}

func TestWithEndOfOptions(t *testing.T) {
	got := WithEndOfOptions([]string{"-L"}, "-evil-flag")
	want := []string{"-L", "--", "-evil-flag"}
	if !slices.Equal(got, want) {
		t.Fatalf("WithEndOfOptions = %v, want %v", got, want)
	}

	// Does not duplicate "--" when already present at end of prefix.
	gotNoDup := WithEndOfOptions([]string{"info", "-L", "--"}, "openssl")
	wantNoDup := []string{"info", "-L", "--", "openssl"}
	if !slices.Equal(gotNoDup, wantNoDup) {
		t.Fatalf("WithEndOfOptions(existing --) = %v, want %v", gotNoDup, wantNoDup)
	}

	// Does not alias or mutate caller's prefix slice.
	prefix := make([]string, 1, 4)
	prefix[0] = "-ql"
	_ = WithEndOfOptions(prefix, "pkg-a")
	if len(prefix) != 1 || prefix[0] != "-ql" {
		t.Fatalf("prefix slice mutated: %v", prefix)
	}
}

func TestEnsureCLocaleEnvAndCommandContext(t *testing.T) {
	base := []string{"PATH=/usr/bin", "LC_ALL=ru_RU.UTF-8", "LANGUAGE=de_DE"}
	env, err := EnsureCLocaleEnv(base, []string{"LC_ALL=fr_FR.UTF-8", "DEBIAN_FRONTEND=noninteractive"})
	if err != nil {
		t.Fatalf("EnsureCLocaleEnv: %v", err)
	}
	lcAllCount := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, "LANGUAGE=") {
			t.Fatalf("expected LANGUAGE stripped, got %v", env)
		}
		if strings.HasPrefix(kv, "LC_ALL=") {
			lcAllCount++
			if kv != "LC_ALL=C" {
				t.Fatalf("expected LC_ALL=C only, got %q in %v", kv, env)
			}
		}
	}
	if lcAllCount != 1 {
		t.Fatalf("expected exactly one LC_ALL=C entry, got %d in %v", lcAllCount, env)
	}
	if !slices.Contains(env, "DEBIAN_FRONTEND=noninteractive") {
		t.Fatalf("expected custom extra env preserved, got %v", env)
	}

	// Malformed extra env rejected.
	if _, err := EnsureCLocaleEnv(base, []string{"NO_EQUALS"}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for malformed env, got %v", err)
	}
	if _, err := EnsureCLocaleEnv(base, []string{"FOO=bar\x00baz"}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for NUL in env, got %v", err)
	}

	// CommandContext rejects NUL args and enforces LC_ALL=C.
	if _, err := CommandContext(context.Background(), []string{"echo"}, "echo", "bad\x00arg"); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for NUL arg, got %v", err)
	}
	cmd, err := CommandContext(context.Background(), []string{"echo"}, "echo", "hello")
	if err != nil {
		t.Fatalf("CommandContext(echo): %v", err)
	}
	if !slices.Contains(cmd.Env, "LC_ALL=C") {
		t.Fatalf("expected LC_ALL=C in cmd.Env, got %v", cmd.Env)
	}
}

func TestRunAndRunWithEnvExecution(t *testing.T) {
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env binary not in PATH")
	}
	out, err := RunWithEnv(context.Background(), []string{envBin}, []string{"VIGIL_TEST_VAR=ok", "LC_ALL=fr_FR.UTF-8"}, envBin)
	if err != nil {
		t.Fatalf("RunWithEnv(env): %v (out=%s)", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "LC_ALL=C") {
		t.Fatalf("expected LC_ALL=C in child environment, got:\n%s", text)
	}
	if !strings.Contains(text, "VIGIL_TEST_VAR=ok") {
		t.Fatalf("expected VIGIL_TEST_VAR=ok in child environment, got:\n%s", text)
	}

	// Run fails closed on disallowed binary before executing.
	if _, err := Run(context.Background(), []string{envBin}, "sh", "-c", "echo pwned"); !errors.Is(err, ErrShellDisallowed) {
		t.Fatalf("expected ErrShellDisallowed, got %v", err)
	}
}

func TestCommandContextPathValidationAndExecution(t *testing.T) {
	ctx := context.Background()

	// Relative, empty, whitespace-padded, unclean, traversal, root, and metachar paths fail closed.
	for _, bad := range []string{
		"",
		"  ",
		"vigil",
		"./vigil",
		"../vigil",
		" /usr/bin/vigil",
		"/usr/bin/vigil ",
		"/",
		"/usr/bin/../bin/vigil",
		"/usr/bin//vigil",
		"/usr/bin/vigil/",
		"/usr/bin/vigil;id",
		"/usr/bin/vigil|cat",
		"/usr/bin/vigil$(id)",
		"/usr/bin/vigil\x00",
		"/usr/bin/vigil\n",
	} {
		if _, err := CommandContextPath(ctx, nil, bad, "version"); !errors.Is(err, ErrEmptyBinary) {
			t.Fatalf("CommandContextPath(%q) = %v, want ErrEmptyBinary", bad, err)
		}
	}

	// Disallowed shell interpreters fail closed even with clean absolute paths.
	for _, sh := range []string{
		"/bin/sh",
		"/usr/bin/bash",
		"/bin/zsh",
		"/bin/dash",
		"/usr/local/bin/fish",
		"/usr/local/bin/pwsh",
		"/tmp/powershell.exe",
		"/tmp/cmd.exe",
	} {
		if _, err := CommandContextPath(ctx, nil, sh, "-c", "echo pwned"); !errors.Is(err, ErrShellDisallowed) {
			t.Fatalf("CommandContextPath(%q) = %v, want ErrShellDisallowed", sh, err)
		}
	}

	// NUL arguments and malformed extraEnv are rejected.
	if _, err := CommandContextPath(ctx, nil, "/usr/bin/vigil", "bad\x00arg"); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("CommandContextPath with NUL arg = %v, want ErrInvalidArg", err)
	}
	if _, err := CommandContextPath(ctx, []string{"BAD_ENV"}, "/usr/bin/vigil", "version"); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("CommandContextPath with malformed env = %v, want ErrInvalidArg", err)
	}

	// Valid clean absolute path succeeds, enforces LC_ALL=C, preserves extraEnv, and executes.
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env binary not in PATH")
	}
	cmd, err := CommandContextPath(ctx, []string{"VIGIL_SELFCHECK=1", "LC_ALL=de_DE.UTF-8"}, envBin)
	if err != nil {
		t.Fatalf("CommandContextPath(%q) failed: %v", envBin, err)
	}
	if !slices.Contains(cmd.Env, "LC_ALL=C") {
		t.Fatalf("expected LC_ALL=C in cmd.Env, got %v", cmd.Env)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cmd.CombinedOutput() failed: %v (out=%s)", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "LC_ALL=C") || !strings.Contains(text, "VIGIL_SELFCHECK=1") {
		t.Fatalf("expected LC_ALL=C and VIGIL_SELFCHECK=1 in output, got:\n%s", text)
	}
}
