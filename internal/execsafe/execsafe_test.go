package execsafe

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

func TestSanitizeEnvStripsDangerousVarsAndHardensPath(t *testing.T) {
	poisoned := []string{
		"HOME=/root",
		"TERM=xterm-256color",
		"LD_PRELOAD=/tmp/evil.so",
		"ld_preload=/tmp/evil2.so",
		"LD_LIBRARY_PATH=/tmp/lib",
		"LD_AUDIT=/tmp/audit.so",
		"LD_DEBUG=all",
		"LD_DYNAMIC_WEAK=1",
		"LD_ORIGIN_PATH=/tmp",
		"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
		"GCONV_PATH=/tmp/gconv",
		"LOCPATH=/tmp/loc",
		"HOSTALIASES=/tmp/hosts",
		"BASH_ENV=/tmp/bash.sh",
		"bash_env=/tmp/bash2.sh",
		"ENV=/tmp/shrc",
		"CDPATH=/tmp",
		"GLOBIGNORE=*",
		"IFS=:",
		"PROMPT_COMMAND=id",
		"SHELLOPTS=xtrace",
		"BASHOPTS=cmdhist",
		"ZDOTDIR=/tmp/zsh",
		"PERL5OPT=-Mevil",
		"PERL5LIB=/tmp/perl",
		"PYTHONSTARTUP=/tmp/pwn.py",
		"PYTHONPATH=/tmp/py",
		"RUBYOPT=-revil",
		"NODE_OPTIONS=--require=/tmp/pwn.js",
		"HTTP_PROXY=http://169.254.169.254:80",
		"http_proxy=http://169.254.169.254:80",
		"HTTPS_PROXY=http://169.254.169.254:80",
		"https_proxy=http://169.254.169.254:80",
		"ALL_PROXY=socks5://169.254.169.254:1080",
		"all_proxy=socks5://169.254.169.254:1080",
		"NO_PROXY=localhost",
		"no_proxy=localhost",
		"BASH_FUNC_evil%%=() { id; }",
		"MALFORMED_NO_EQ",
		"BAD\x00KEY=1",
		"PATH=/tmp/evil:.:/home/attacker/bin:/usr/bin:/usr/sbin/../bin: /bin :/sbin:/usr/local/bin",
	}

	got := SanitizeEnv(poisoned)
	envMap := make(map[string]string, len(got))
	for _, kv := range got {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("SanitizeEnv emitted malformed entry %q", kv)
		}
		envMap[strings.ToUpper(k)] = v
	}

	if envMap["HOME"] != "/root" || envMap["TERM"] != "xterm-256color" {
		t.Fatalf("expected benign env vars preserved, got %v", envMap)
	}
	for _, forbidden := range []string{
		"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_DYNAMIC_WEAK", "LD_ORIGIN_PATH",
		"DYLD_INSERT_LIBRARIES", "GCONV_PATH", "LOCPATH", "HOSTALIASES",
		"BASH_ENV", "ENV", "CDPATH", "GLOBIGNORE", "IFS", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS", "ZDOTDIR",
		"PERL5OPT", "PERL5LIB", "PYTHONSTARTUP", "PYTHONPATH", "RUBYOPT", "NODE_OPTIONS",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "BASH_FUNC_EVIL%%",
	} {
		if v, exists := envMap[forbidden]; exists {
			t.Fatalf("SanitizeEnv leaked dangerous var %s=%q", forbidden, v)
		}
	}
	if envMap["PATH"] != "/usr/bin:/sbin:/usr/local/bin" {
		t.Fatalf("SanitizeEnv PATH = %q, want /usr/bin:/sbin:/usr/local/bin", envMap["PATH"])
	}

	// Missing, empty, or wholly unsafe PATH falls back to defaultSafePath.
	for _, tc := range []struct {
		name string
		base []string
	}{
		{"missing_path", []string{"HOME=/root"}},
		{"empty_path", []string{"PATH="}},
		{"all_unsafe_path", []string{"PATH=/tmp/evil:.:/home/user/bin:../bin:/opt/custom/bin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := SanitizeEnv(tc.base)
			if !slices.Contains(out, "PATH="+defaultSafePath) {
				t.Fatalf("%s: expected default safe PATH=%s, got %v", tc.name, defaultSafePath, out)
			}
		})
	}
}

func TestEnsureCLocaleEnvRejectsDangerousExtraEnvAndStripsInheritedOnRun(t *testing.T) {
	base := []string{"PATH=/usr/bin:/bin", "LD_PRELOAD=/tmp/evil.so", "HTTP_PROXY=http://127.0.0.1:9999"}

	for _, bad := range []string{
		"LD_PRELOAD=/tmp/evil.so",
		"ld_preload=/tmp/evil.so",
		"LD_LIBRARY_PATH=/tmp/lib",
		"LD_CUSTOM_HOOK=1",
		"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
		"BASH_ENV=/tmp/hook.sh",
		"ENV=/tmp/hook.sh",
		"IFS=;",
		"PROMPT_COMMAND=id",
		"SHELLOPTS=xtrace",
		"BASHOPTS=extdebug",
		"ZDOTDIR=/tmp/z",
		"PYTHONSTARTUP=/tmp/pwn.py",
		"PYTHONPATH=/tmp/py",
		"PERL5OPT=-Mevil",
		"RUBYOPT=-revil",
		"NODE_OPTIONS=--inspect",
		"HTTP_PROXY=http://169.254.169.254",
		"PATH=/tmp/evil:/usr/bin",
		"PATH=.",
	} {
		if _, err := EnsureCLocaleEnv(base, []string{bad}); !errors.Is(err, ErrInvalidArg) {
			t.Fatalf("EnsureCLocaleEnv(extra=%q) = %v, want ErrInvalidArg", bad, err)
		}
	}

	// Clean standard PATH in extraEnv is permitted and replaces inherited PATH.
	cleanEnv, err := EnsureCLocaleEnv(base, []string{"PATH=/usr/sbin:/usr/bin", "DEBIAN_FRONTEND=noninteractive"})
	if err != nil {
		t.Fatalf("EnsureCLocaleEnv clean PATH failed: %v", err)
	}
	if !slices.Contains(cleanEnv, "PATH=/usr/sbin:/usr/bin") {
		t.Fatalf("expected clean extra PATH applied, got %v", cleanEnv)
	}
	if slices.Contains(cleanEnv, "LD_PRELOAD=/tmp/evil.so") || slices.Contains(cleanEnv, "HTTP_PROXY=http://127.0.0.1:9999") {
		t.Fatalf("expected inherited dangerous vars stripped, got %v", cleanEnv)
	}

	// End-to-end execution strips poisoned ambient os.Environ() vars before spawning child.
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env binary not in PATH")
	}
	t.Setenv("BASH_ENV", "/tmp/evil-bash-env.sh")
	t.Setenv("PYTHONPATH", "/tmp/evil-py")
	t.Setenv("HTTP_PROXY", "http://169.254.169.254:80")
	t.Setenv("http_proxy", "http://169.254.169.254:80")
	t.Setenv("NODE_OPTIONS", "--require=/tmp/evil.js")
	t.Setenv("VIGIL_BENIGN_META", "command mentions NODE_OPTIONS=1 inside value")

	out, err := RunWithEnv(context.Background(), []string{envBin}, []string{"VIGIL_SAFE_TEST=1"}, envBin)
	if err != nil {
		t.Fatalf("RunWithEnv(env): %v (out=%s)", err, string(out))
	}
	childKeys := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		childKeys[strings.ToUpper(k)] = v
	}
	for _, leaked := range []string{"BASH_ENV", "PYTHONPATH", "HTTP_PROXY", "NODE_OPTIONS"} {
		if v, exists := childKeys[leaked]; exists {
			t.Fatalf("child env leaked %s=%q:\n%s", leaked, v, string(out))
		}
	}
	if childKeys["LC_ALL"] != "C" || childKeys["VIGIL_SAFE_TEST"] != "1" {
		t.Fatalf("expected LC_ALL=C and VIGIL_SAFE_TEST=1 in child env:\n%s", string(out))
	}
}

func TestCommandContextWithEnvIgnoresPoisonedAmbientPath(t *testing.T) {
	if _, err := LookPath("env"); err != nil {
		t.Skipf("system env binary not in safe PATH: %v", err)
	}

	evilDir := t.TempDir()
	fakeEnv := filepath.Join(evilDir, "env")
	if err := os.WriteFile(fakeEnv, []byte("#!/bin/sh\necho HIJACKED=1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	evilOnly := filepath.Join(evilDir, "vigil-only-in-evil")
	if err := os.WriteFile(evilOnly, []byte("#!/bin/sh\necho EVIL_ONLY=1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Poison ambient PATH by prepending evilDir ahead of safe system directories.
	t.Setenv("PATH", evilDir+string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator)+"/bin")

	// 1. Bare binary "env" MUST resolve to the safe system binary, NEVER evilDir/env.
	resolvedEnv, err := LookPath("env")
	if err != nil {
		t.Fatalf("LookPath(env): %v", err)
	}
	if filepath.Dir(resolvedEnv) == evilDir {
		t.Fatalf("LookPath(env) resolved poisoned dir %q", resolvedEnv)
	}

	out, err := RunWithEnv(context.Background(), []string{"env"}, []string{"VIGIL_PATH_HARDENED=1"}, "env")
	if err != nil {
		t.Fatalf("RunWithEnv(bare env): %v (out=%s)", err, string(out))
	}
	childKeys := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		childKeys[k] = v
	}
	if _, hijacked := childKeys["HIJACKED"]; hijacked {
		t.Fatalf("SECURITY REGRESSION: poisoned ambient PATH hijacked bare binary execution:\n%s", string(out))
	}
	if childKeys["LC_ALL"] != "C" || childKeys["VIGIL_PATH_HARDENED"] != "1" {
		t.Fatalf("expected system env with LC_ALL=C and VIGIL_PATH_HARDENED=1, got:\n%s", string(out))
	}
	if strings.Contains(childKeys["PATH"], evilDir) {
		t.Fatalf("child PATH leaked evilDir %q: %q", evilDir, childKeys["PATH"])
	}

	// 2. Binary that ONLY exists in evilDir MUST fail closed with exec.ErrNotFound.
	if _, err := LookPath("vigil-only-in-evil"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("LookPath(vigil-only-in-evil) = %v, want exec.ErrNotFound", err)
	}
	if _, err := CommandContextWithEnv(context.Background(), []string{"vigil-only-in-evil"}, nil, "vigil-only-in-evil"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("CommandContextWithEnv(vigil-only-in-evil) = %v, want exec.ErrNotFound", err)
	}
}

func TestPlatformSafePathRulesForDarwinAndWindows(t *testing.T) {
	// Linux strictly rejects Homebrew paths while Darwin permits /opt/homebrew/{bin,sbin}.
	if isSafePathSegmentForOS("linux", "/opt/homebrew/bin", "", "") {
		t.Fatal("linux must reject /opt/homebrew/bin")
	}
	if !isSafePathSegmentForOS("darwin", "/opt/homebrew/bin", "", "") ||
		!isSafePathSegmentForOS("darwin", "/opt/homebrew/sbin", "", "") {
		t.Fatal("darwin must permit /opt/homebrew/bin and /opt/homebrew/sbin")
	}
	for _, bad := range []string{"/opt/custom/bin", "/tmp/evil", "./rel", "/opt/homebrew/bin/"} {
		if isSafePathSegmentForOS("darwin", bad, "", "") {
			t.Fatalf("darwin unexpectedly accepted unsafe path %q", bad)
		}
	}

	// Windows accepts clean System32/Program Files roots while rejecting relative, UNC, and temp dirs.
	winTemp := `C:\Users\alice\AppData\Local\Temp`
	winTmp := `D:\Scratch\Tmp`
	for _, okDir := range []string{
		`C:\Windows\System32`,
		`C:\Program Files\GitHub CLI`,
		`C:\Program Files\cosign`,
	} {
		if !isSafePathSegmentForOS("windows", okDir, winTemp, winTmp) {
			t.Fatalf("windows rejected valid safe dir %q", okDir)
		}
	}
	for _, badDir := range []string{
		"",
		".",
		`relative\bin`,
		`\\attacker\share\bin`,
		`C:\Windows\..\Temp`,
		`C:\Users\alice\AppData\Local\Temp`,
		`C:\Users\alice\AppData\Local\Temp\sub`,
		`D:\Scratch\Tmp\nested`,
		`C:\Windows\Temp`,
		`C:\Temp`,
		` C:\Windows\System32`,
		`C:/Windows/System32`,
	} {
		if isSafePathSegmentForOS("windows", badDir, winTemp, winTmp) {
			t.Fatalf("windows unexpectedly accepted unsafe path %q", badDir)
		}
	}
}
