package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"vigil/internal/updater"
)

// UpdateFlags holds parsed CLI flags for the `upd` / `update` subcommand.
type UpdateFlags struct {
	CheckOnly        bool
	TargetVersion    string
	RequireSignature bool
	ExpectedSHA256   string
	Force            bool
	NoRestart        bool
	AutoRestart      bool
	Yes              bool
	ShowHelp         bool
}

// UpdateDeps injects metadata, platform hooks, and test doubles for RunUpdateWithDeps.
type UpdateDeps struct {
	AppName        string
	BinaryName     string
	CurrentVersion string
	ConfigPath     string
	Stdout         io.Writer
	Stderr         io.Writer
	NewClient      func() *updater.Client
	ExecutablePath func() (string, error)
	CachePath      string
	GOOS           string
	GOARCH         string
	PrepareFn      func(cfgPath string) any
	FinalizeFn     func(ctx context.Context, stdout, stderr io.Writer, info any, targetPath, backupPath, binSHA256 string, opts UpdateFlags) error
	ReplaceFn      func(targetPath, newBinPath string, selfCheckFn func(string) error) (string, error)
	SelfCheckFn    func(binPath string) error
}

// DefaultFinalizeUpdate removes backup binaries after non-daemon updates.
func DefaultFinalizeUpdate(
	_ context.Context,
	_ io.Writer,
	_ io.Writer,
	_ any,
	targetPath, backupPath, _ string,
	_ UpdateFlags,
) error {
	if backupPath != "" {
		// On Windows the running backup .exe may stay locked until process exit; ignore error and prune next run.
		_ = os.Remove(backupPath)
	}
	updater.CleanStaleBackups(targetPath)
	return nil
}

// RunUpdate executes `upd` using App metadata and optional platform hooks.
func (a *App) RunUpdate(
	cfgPath string,
	args []string,
	prepareFn func(cfgPath string) any,
	finalizeFn func(ctx context.Context, stdout, stderr io.Writer, info any, targetPath, backupPath, binSHA256 string, opts UpdateFlags) error,
) error {
	return RunUpdateWithDeps(context.Background(), args, UpdateDeps{
		AppName:        a.Meta.EffectiveAppName(),
		BinaryName:     a.Meta.EffectiveBinaryName(),
		CurrentVersion: a.Meta.EffectiveVersion(),
		ConfigPath:     cfgPath,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		NewClient:      updater.NewClient,
		ExecutablePath: os.Executable,
		CachePath:      updater.DefaultCachePath(),
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		PrepareFn:      prepareFn,
		FinalizeFn:     finalizeFn,
		ReplaceFn:      updater.ReplaceExecutable,
	})
}

// ParseUpdateFlags parses `upd` / `update` CLI flags.
func ParseUpdateFlags(appName string, args []string) (UpdateFlags, error) {
	if strings.TrimSpace(appName) == "" {
		appName = "vigil"
	}
	var f UpdateFlags
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		switch {
		case IsHelpFlag(arg):
			f.ShowHelp = true
			return f, nil
		case arg == "--check":
			f.CheckOnly = true
		case arg == "--require-signature":
			f.RequireSignature = true
		case arg == "--force" || arg == "-f":
			f.Force = true
		case arg == "--no-restart":
			f.NoRestart = true
		case arg == "--auto-restart":
			f.AutoRestart = true
		case arg == "--yes" || arg == "-y":
			f.Yes = true
		case arg == "--version":
			if i+1 >= len(args) {
				return f, errors.New("flag --version requires a release tag (e.g. v0.5.1)")
			}
			f.TargetVersion = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--version="):
			f.TargetVersion = strings.TrimSpace(strings.TrimPrefix(arg, "--version="))
		case arg == "--expected-sha256":
			if i+1 >= len(args) {
				return f, errors.New("flag --expected-sha256 requires a 64-character hex digest")
			}
			f.ExpectedSHA256 = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--expected-sha256="):
			f.ExpectedSHA256 = strings.TrimSpace(strings.TrimPrefix(arg, "--expected-sha256="))
		default:
			return f, fmt.Errorf("unknown flag %q (run '%s upd --help' for usage)", arg, appName)
		}
	}
	if f.NoRestart && f.AutoRestart {
		return f, errors.New("--no-restart and --auto-restart cannot be combined")
	}
	if f.TargetVersion != "" && !updater.ValidTag(f.TargetVersion) {
		return f, fmt.Errorf("invalid release tag %q (expected semver like v0.5.1)", f.TargetVersion)
	}
	return f, nil
}

func printUpdateUsage(w io.Writer, appName, binaryName string) {
	if strings.TrimSpace(appName) == "" {
		appName = "vigil"
	}
	if strings.TrimSpace(binaryName) == "" {
		binaryName = updater.DefaultBinaryName
	}
	fmt.Fprintf(w, "Usage: %s upd [flags]   (alias: %s update)\n", appName, appName)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Check for or install prebuilt %s releases from GitHub Releases.\n", binaryName)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --check                    Check for newer releases without modifying anything")
	fmt.Fprintln(w, "  --version <vX.Y.Z>         Install a specific release tag (default: latest)")
	fmt.Fprintln(w, "  --expected-sha256 <hex>    Verify release archive against a pinned 64-hex SHA-256")
	fmt.Fprintln(w, "  --require-signature        Abort if neither cosign nor gh attestation is available")
	fmt.Fprintln(w, "  --force                    Reinstall even when current version matches target")
	if binaryName == updater.DefaultBinaryName {
		fmt.Fprintln(w, "  --no-restart               (Linux) Skip restarting vigil systemd service after update")
		fmt.Fprintln(w, "  --auto-restart             (Linux node) Restart vigil service without prompting (use after Hub re-pin)")
		fmt.Fprintln(w, "  -y, --yes                  Non-interactive confirmation (skips node restart so Hub re-pin runs first)")
	}
	fmt.Fprintln(w, "  -h, --help                 Show this help")
}

// RunUpdateWithDeps checks for, downloads, verifies, and installs a release binary.
func RunUpdateWithDeps(ctx context.Context, args []string, deps UpdateDeps) error {
	appName := strings.TrimSpace(deps.AppName)
	binaryName := strings.TrimSpace(deps.BinaryName)
	if binaryName == "" {
		if appName == updater.BinaryNameCLI {
			binaryName = updater.BinaryNameCLI
		} else {
			binaryName = updater.DefaultBinaryName
		}
	}
	if appName == "" {
		appName = binaryName
	}

	if deps.Stdout == nil {
		deps.Stdout = os.Stdout
	}
	if deps.Stderr == nil {
		deps.Stderr = os.Stderr
	}
	if deps.NewClient == nil {
		deps.NewClient = updater.NewClient
	}
	if deps.ExecutablePath == nil {
		deps.ExecutablePath = os.Executable
	}
	if deps.ReplaceFn == nil {
		deps.ReplaceFn = updater.ReplaceExecutable
	}
	if deps.PrepareFn == nil {
		deps.PrepareFn = func(string) any { return nil }
	}
	if deps.FinalizeFn == nil {
		deps.FinalizeFn = DefaultFinalizeUpdate
	}
	if deps.GOOS == "" {
		deps.GOOS = runtime.GOOS
	}
	if deps.GOARCH == "" {
		deps.GOARCH = runtime.GOARCH
	}

	opts, err := ParseUpdateFlags(appName, args)
	if err != nil {
		return err
	}
	if opts.ShowHelp {
		printUpdateUsage(deps.Stdout, appName, binaryName)
		return nil
	}

	st := NewStylerForApp(deps.Stdout, appName)
	stErr := NewStylerForApp(deps.Stderr, appName)

	cli := deps.NewClient()
	if strings.TrimSpace(deps.BinaryName) != "" || strings.TrimSpace(cli.BinaryName) == "" {
		cli.BinaryName = binaryName
	}
	targetTag := opts.TargetVersion
	if targetTag == "" {
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		latest, cErr := cli.CheckLatest(checkCtx)
		cancel()
		if cErr != nil {
			return cErr
		}
		targetTag = latest
		if deps.CachePath != "" {
			_ = updater.WriteCache(deps.CachePath, targetTag, time.Now().UTC())
		}
	}

	curVer := strings.TrimSpace(deps.CurrentVersion)
	if curVer == "" {
		curVer = "dev"
	}

	cmp, comparable := updater.CompareVersions(targetTag, curVer)
	if opts.CheckOnly {
		switch {
		case comparable && cmp > 0:
			st.Info(deps.Stdout, "update available: %s -> %s (run '%s upd' to update)", CleanTerm(curVer), CleanTerm(targetTag), appName)
		case comparable && cmp == 0:
			st.OK(deps.Stdout, "%s is up to date (%s)", appName, CleanTerm(curVer))
		case comparable && cmp < 0:
			st.OK(deps.Stdout, "%s %s is newer than latest release %s", appName, CleanTerm(curVer), CleanTerm(targetTag))
		default:
			st.Info(deps.Stdout, "current build %s · latest GitHub release: %s (run '%s upd' to install)", CleanTerm(curVer), CleanTerm(targetTag), appName)
		}
		return nil
	}

	if comparable && cmp == 0 && !opts.Force {
		st.OK(deps.Stdout, "%s is already up to date (%s)", appName, CleanTerm(curVer))
		return nil
	}
	if comparable && cmp < 0 && !opts.Force {
		st.OK(deps.Stdout, "%s %s is already newer than %s (pass --force to downgrade)", appName, CleanTerm(curVer), CleanTerm(targetTag))
		return nil
	}

	exePath, err := deps.ExecutablePath()
	if err != nil {
		return fmt.Errorf("locate current %s executable: %w", appName, err)
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil && resolved != "" {
		exePath = resolved
	}

	st.Info(deps.Stdout, "updating %s %s %s %s (%s/%s) at %s", appName, CleanTerm(curVer), GlyphArrow, CleanTerm(targetTag), deps.GOOS, deps.GOARCH, CleanTerm(exePath))

	requireSig := opts.RequireSignature || updater.RequireSignatureFromEnv()
	dlCtx, dlCancel := context.WithTimeout(ctx, 2*time.Minute)
	dlRes, err := cli.DownloadAndExtract(dlCtx, updater.DownloadOptions{
		Tag:              targetTag,
		BinaryName:       binaryName,
		GOOS:             deps.GOOS,
		GOARCH:           deps.GOARCH,
		ExpectedSHA256:   opts.ExpectedSHA256,
		RequireSignature: requireSig,
	})
	dlCancel()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dlRes.TempDir) }()

	switch dlRes.SigStatus {
	case updater.SignatureCosign:
		st.OK(deps.Stdout, "verified SHA-256 checksum and Sigstore Cosign signature for %s", dlRes.AssetName)
	case updater.SignatureGHAttestation:
		st.OK(deps.Stdout, "verified SHA-256 checksum and GitHub build provenance attestation for %s", dlRes.AssetName)
	case updater.SignaturePinnedSHA256:
		st.OK(deps.Stdout, "verified archive against pinned SHA-256 for %s", dlRes.AssetName)
	case updater.SignatureSkippedWarning:
		st.OK(deps.Stdout, "verified SHA-256 checksum for %s", dlRes.AssetName)
		stErr.Warn(deps.Stderr, "cryptographic signature verification was skipped because neither cosign nor gh is installed.")
		fmt.Fprintln(deps.Stderr, "  Only checksums.txt SHA-256 over HTTPS was checked (release signatures were NOT verified).")
		fmt.Fprintln(deps.Stderr, "  Recommend installing cosign or gh and passing --require-signature, or pinning --expected-sha256 <hex>.")
	}

	// Inspect role/node identity BEFORE replacing binary (preserving /proc/self/exe trust on Linux).
	platInfo := deps.PrepareFn(deps.ConfigPath)

	selfCheckFn := deps.SelfCheckFn
	if selfCheckFn == nil {
		selfCheckFn = updater.VerifyBinaryVersionSelfCheck(binaryName, targetTag)
	}
	backupPath, err := deps.ReplaceFn(exePath, dlRes.BinaryPath, selfCheckFn)
	if err != nil {
		if errors.Is(err, updater.ErrPermissionDenied) {
			if deps.GOOS == "windows" {
				return fmt.Errorf("%w — re-run from an elevated terminal or replace %s manually", err, exePath)
			}
			return fmt.Errorf("%w — re-run with: sudo %s upd", err, appName)
		}
		return err
	}

	if err := deps.FinalizeFn(ctx, deps.Stdout, deps.Stderr, platInfo, exePath, backupPath, dlRes.BinarySHA256, opts); err != nil {
		return err
	}

	if deps.CachePath != "" {
		_ = updater.WriteCache(deps.CachePath, targetTag, time.Now().UTC())
	}
	st.OK(deps.Stdout, "updated %s %s %s %s", appName, CleanTerm(curVer), GlyphArrow, CleanTerm(targetTag))
	return nil
}

// CachedUpdateHintVersion checks the local update-check cache and optionally refreshes it.
func CachedUpdateHintVersion(curVer, cachePath string, allowRefresh bool) string {
	if updater.UpdateCheckDisabled() || !updater.ValidTag(curVer) {
		return ""
	}
	if cr, ok := updater.ReadCachedCheck(curVer, cachePath, updater.DefaultCheckTTL); ok {
		if cr.UpdateAvailable {
			return cr.LatestVersion
		}
		return ""
	}
	if !allowRefresh {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	cr, err := updater.NewClient().CachedCheck(ctx, curVer, cachePath, updater.DefaultCheckTTL)
	if err == nil && cr != nil && cr.UpdateAvailable {
		return cr.LatestVersion
	}
	return ""
}

// AsyncRefreshUpdateCache populates the local update-check cache in the background.
func AsyncRefreshUpdateCache(curVer, cachePath string) {
	if updater.UpdateCheckDisabled() || !updater.ValidTag(curVer) {
		return
	}
	if _, ok := updater.ReadCachedCheck(curVer, cachePath, updater.DefaultCheckTTL); ok {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = updater.NewClient().CachedCheck(ctx, curVer, cachePath, updater.DefaultCheckTTL)
	}()
}
