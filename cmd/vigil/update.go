package main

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

type updateFlags struct {
	checkOnly        bool
	targetVersion    string
	requireSignature bool
	expectedSHA256   string
	force            bool
	noRestart        bool
	autoRestart      bool
	yes              bool
	showHelp         bool
}

type updateDeps struct {
	currentVersion string
	cfgPath        string
	stdout         io.Writer
	stderr         io.Writer
	newClient      func() *updater.Client
	executablePath func() (string, error)
	cachePath      string
	goos           string
	goarch         string
	prepareFn      func(cfgPath string) platformUpdateInfo
	finalizeFn     func(ctx context.Context, stdout, stderr io.Writer, info platformUpdateInfo, targetPath, backupPath, binSHA256 string, opts updateFlags) error
	replaceFn      func(targetPath, newBinPath string, selfCheckFn func(string) error) (string, error)
	selfCheckFn    func(binPath string) error
}

func runUpdate(cfgPath string, args []string) error {
	return runUpdateWithDeps(context.Background(), args, updateDeps{
		currentVersion: Version,
		cfgPath:        cfgPath,
		stdout:         os.Stdout,
		stderr:         os.Stderr,
		newClient:      updater.NewClient,
		executablePath: os.Executable,
		cachePath:      updater.DefaultCachePath(),
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		prepareFn:      preparePlatformUpdate,
		finalizeFn:     finalizePlatformUpdate,
		replaceFn:      updater.ReplaceExecutable,
	})
}

func parseUpdateFlags(args []string) (updateFlags, error) {
	var f updateFlags
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		switch {
		case isHelpFlag(a):
			f.showHelp = true
			return f, nil
		case a == "--check":
			f.checkOnly = true
		case a == "--require-signature":
			f.requireSignature = true
		case a == "--force" || a == "-f":
			f.force = true
		case a == "--no-restart":
			f.noRestart = true
		case a == "--auto-restart":
			f.autoRestart = true
		case a == "--yes" || a == "-y":
			f.yes = true
		case a == "--version":
			if i+1 >= len(args) {
				return f, errors.New("flag --version requires a release tag (e.g. v0.5.1)")
			}
			f.targetVersion = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--version="):
			f.targetVersion = strings.TrimSpace(strings.TrimPrefix(a, "--version="))
		case a == "--expected-sha256":
			if i+1 >= len(args) {
				return f, errors.New("flag --expected-sha256 requires a 64-character hex digest")
			}
			f.expectedSHA256 = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--expected-sha256="):
			f.expectedSHA256 = strings.TrimSpace(strings.TrimPrefix(a, "--expected-sha256="))
		default:
			return f, fmt.Errorf("unknown flag %q (run 'vigil upd --help' for usage)", a)
		}
	}
	if f.noRestart && f.autoRestart {
		return f, errors.New("--no-restart and --auto-restart cannot be combined")
	}
	if f.targetVersion != "" && !updater.ValidTag(f.targetVersion) {
		return f, fmt.Errorf("invalid release tag %q (expected semver like v0.5.1)", f.targetVersion)
	}
	return f, nil
}

func printUpdateUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vigil upd [flags]   (alias: vigil update)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Check for or install prebuilt vigil releases from GitHub Releases.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --check                    Check for newer releases without modifying anything")
	fmt.Fprintln(w, "  --version <vX.Y.Z>         Install a specific release tag (default: latest)")
	fmt.Fprintln(w, "  --expected-sha256 <hex>    Verify release archive against a pinned 64-hex SHA-256")
	fmt.Fprintln(w, "  --require-signature        Abort if neither cosign nor gh attestation is available")
	fmt.Fprintln(w, "  --force                    Reinstall even when current version matches target")
	fmt.Fprintln(w, "  --no-restart               (Linux) Skip restarting vigil systemd service after update")
	fmt.Fprintln(w, "  --auto-restart             (Linux node) Restart vigil service without prompting (use after Hub re-pin)")
	fmt.Fprintln(w, "  -y, --yes                  Non-interactive confirmation (skips node restart so Hub re-pin runs first)")
	fmt.Fprintln(w, "  -h, --help                 Show this help")
}

func runUpdateWithDeps(ctx context.Context, args []string, deps updateDeps) error {
	if deps.stdout == nil {
		deps.stdout = os.Stdout
	}
	if deps.stderr == nil {
		deps.stderr = os.Stderr
	}
	if deps.newClient == nil {
		deps.newClient = updater.NewClient
	}
	if deps.executablePath == nil {
		deps.executablePath = os.Executable
	}
	if deps.replaceFn == nil {
		deps.replaceFn = updater.ReplaceExecutable
	}
	if deps.prepareFn == nil {
		deps.prepareFn = preparePlatformUpdate
	}
	if deps.finalizeFn == nil {
		deps.finalizeFn = finalizePlatformUpdate
	}
	if deps.goos == "" {
		deps.goos = runtime.GOOS
	}
	if deps.goarch == "" {
		deps.goarch = runtime.GOARCH
	}

	opts, err := parseUpdateFlags(args)
	if err != nil {
		return err
	}
	if opts.showHelp {
		printUpdateUsage(deps.stdout)
		return nil
	}

	st := newStyler(deps.stdout)
	stErr := newStyler(deps.stderr)

	cli := deps.newClient()
	targetTag := opts.targetVersion
	if targetTag == "" {
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		latest, cErr := cli.CheckLatest(checkCtx)
		cancel()
		if cErr != nil {
			return cErr
		}
		targetTag = latest
		if deps.cachePath != "" {
			_ = updater.WriteCache(deps.cachePath, targetTag, time.Now().UTC())
		}
	}

	curVer := strings.TrimSpace(deps.currentVersion)
	if curVer == "" {
		curVer = "dev"
	}

	cmp, comparable := updater.CompareVersions(targetTag, curVer)
	if opts.checkOnly {
		switch {
		case comparable && cmp > 0:
			st.info(deps.stdout, "update available: %s -> %s (run 'vigil upd' to update)", cleanTerm(curVer), cleanTerm(targetTag))
		case comparable && cmp == 0:
			st.ok(deps.stdout, "vigil is up to date (%s)", cleanTerm(curVer))
		case comparable && cmp < 0:
			st.ok(deps.stdout, "vigil %s is newer than latest release %s", cleanTerm(curVer), cleanTerm(targetTag))
		default:
			st.info(deps.stdout, "current build %s · latest GitHub release: %s (run 'vigil upd' to install)", cleanTerm(curVer), cleanTerm(targetTag))
		}
		return nil
	}

	if comparable && cmp == 0 && !opts.force {
		st.ok(deps.stdout, "vigil is already up to date (%s)", cleanTerm(curVer))
		return nil
	}
	if comparable && cmp < 0 && !opts.force {
		st.ok(deps.stdout, "vigil %s is already newer than %s (pass --force to downgrade)", cleanTerm(curVer), cleanTerm(targetTag))
		return nil
	}

	exePath, err := deps.executablePath()
	if err != nil {
		return fmt.Errorf("locate current vigil executable: %w", err)
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil && resolved != "" {
		exePath = resolved
	}

	st.info(deps.stdout, "updating vigil %s %s %s (%s/%s) at %s", cleanTerm(curVer), glyphArrow, cleanTerm(targetTag), deps.goos, deps.goarch, cleanTerm(exePath))

	requireSig := opts.requireSignature || updater.RequireSignatureFromEnv()
	dlCtx, dlCancel := context.WithTimeout(ctx, 2*time.Minute)
	dlRes, err := cli.DownloadAndExtract(dlCtx, updater.DownloadOptions{
		Tag:              targetTag,
		GOOS:             deps.goos,
		GOARCH:           deps.goarch,
		ExpectedSHA256:   opts.expectedSHA256,
		RequireSignature: requireSig,
	})
	dlCancel()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dlRes.TempDir) }()

	switch dlRes.SigStatus {
	case updater.SignatureCosign:
		st.ok(deps.stdout, "verified SHA-256 checksum and Sigstore Cosign signature for %s", dlRes.AssetName)
	case updater.SignatureGHAttestation:
		st.ok(deps.stdout, "verified SHA-256 checksum and GitHub build provenance attestation for %s", dlRes.AssetName)
	case updater.SignaturePinnedSHA256:
		st.ok(deps.stdout, "verified archive against pinned SHA-256 for %s", dlRes.AssetName)
	case updater.SignatureSkippedWarning:
		st.ok(deps.stdout, "verified SHA-256 checksum for %s", dlRes.AssetName)
		stErr.warn(deps.stderr, "cryptographic signature verification was skipped because neither cosign nor gh is installed.")
		fmt.Fprintln(deps.stderr, "  Only checksums.txt SHA-256 over HTTPS was checked (release signatures were NOT verified).")
		fmt.Fprintln(deps.stderr, "  Recommend installing cosign or gh and passing --require-signature, or pinning --expected-sha256 <hex>.")
	}

	// Inspect role/node identity BEFORE replacing binary (preserving /proc/self/exe trust on Linux).
	platInfo := deps.prepareFn(deps.cfgPath)

	selfCheckFn := deps.selfCheckFn
	if selfCheckFn == nil {
		selfCheckFn = updater.VerifyVersionSelfCheck(targetTag)
	}
	backupPath, err := deps.replaceFn(exePath, dlRes.BinaryPath, selfCheckFn)
	if err != nil {
		if errors.Is(err, updater.ErrPermissionDenied) {
			if deps.goos == "windows" {
				return fmt.Errorf("%w — re-run from an elevated terminal or replace %s manually", err, exePath)
			}
			return fmt.Errorf("%w — re-run with: sudo vigil upd", err)
		}
		return err
	}

	if err := deps.finalizeFn(ctx, deps.stdout, deps.stderr, platInfo, exePath, backupPath, dlRes.BinarySHA256, opts); err != nil {
		return err
	}

	if deps.cachePath != "" {
		_ = updater.WriteCache(deps.cachePath, targetTag, time.Now().UTC())
	}
	st.ok(deps.stdout, "updated vigil %s %s %s", cleanTerm(curVer), glyphArrow, cleanTerm(targetTag))
	return nil
}

func cachedUpdateHintVersion(curVer, cachePath string, allowRefresh bool) string {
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

func asyncRefreshUpdateCache(curVer, cachePath string) {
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
