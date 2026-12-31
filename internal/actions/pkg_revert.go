package actions

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

// DefaultIsProtectSystemActive detects whether vigil is running inside a systemd service
// with ProtectSystem=full (or strict), where /usr or /etc is mounted read-only in our mount namespace.
func DefaultIsProtectSystemActive() bool {
	if strings.TrimSpace(os.Getenv("INVOCATION_ID")) == "" {
		return false
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		// mountinfo format: id parent major:minor root mountpoint mountopts ...
		if len(fields) < 6 {
			continue
		}
		mp := fields[4]
		if mp != "/usr" && mp != "/etc" {
			continue
		}
		for _, opt := range strings.Split(fields[5], ",") {
			if opt == "ro" {
				return true
			}
		}
	}
	return false
}

// RunPkgManagerCmd runs a package manager command, delegating through systemd-run
// when running under ProtectSystem=full/strict.
func RunPkgManagerCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	return (execEnv{}).runPkgMgr(ctx, name, args...)
}

func registerUndoActionTool(r core.ToolRegistry, deps Deps) {
	// 8. undo_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "undo_action",
			Description:    "Rollback a previously applied reversible action by action_id using the Action Journal snapshot.",
			Mode:           core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"action_id":{"type":"string"}},"required":["action_id"]}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				ActionID string `json:"action_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil || strings.TrimSpace(p.ActionID) == "" {
				return "", fmt.Errorf("action_id required")
			}
			if deps.Journal == nil {
				return "", fmt.Errorf("action journal unavailable")
			}
			rec, err := deps.Journal.UndoAction(ctx, strings.TrimSpace(p.ActionID))
			if err != nil {
				return "", err
			}
			return mustJSON(map[string]any{
				"action_id":     rec.ID,
				"action_record": rec,
				"status":        rec.Status,
			}), nil
		},
	})
}

func registerConfirmActionTool(r core.ToolRegistry, deps Deps) {
	// 9. confirm_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "confirm_action",
			Description:    "Confirm a Dead-Man's Switch journaled action by action_id to disarm its auto-revert timer.",
			Mode:           core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"action_id":{"type":"string"}},"required":["action_id"]}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				ActionID string `json:"action_id"`
				ID       string `json:"id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			id := strings.TrimSpace(p.ActionID)
			if id == "" {
				id = strings.TrimSpace(p.ID)
			}
			if id == "" {
				return "", fmt.Errorf("action_id required")
			}
			if deps.Journal == nil {
				return "", fmt.Errorf("action journal unavailable")
			}
			if err := deps.Journal.ConfirmAction(ctx, id); err != nil {
				return "", err
			}
			return mustJSON(map[string]any{
				"action_id": id,
				"status":    core.ActionStatusConfirmed,
			}), nil
		},
	})
}

func registerCleanCacheActionTool(r core.ToolRegistry, deps Deps, env execEnv) {
	// 10. clean_cache (strict allowlisted cache & stale /tmp cleanup)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "clean_cache",
			Description: "Safely clean reclaimable system/build caches or stale unreferenced /tmp files (journal_vacuum, apt_clean, docker_builder_prune, docker_image_prune, pkg_cache_clean, tmp_stale_clean). Never deletes live app/DB data or open files.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"op":{"type":"string","enum":["journal_vacuum","apt_clean","docker_builder_prune","docker_image_prune","pkg_cache_clean","tmp_stale_clean"]},
					"target":{"type":"string"},
					"keep_mb":{"type":"integer"},
					"min_age_days":{"type":"integer"},
					"incident_id":{"type":"string"}
				},
				"required":["op"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Op         string `json:"op"`
				Target     string `json:"target"`
				KeepMB     int    `json:"keep_mb"`
				MinAgeDays int    `json:"min_age_days"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			op := strings.TrimSpace(p.Op)
			if !isOneOf(op, "journal_vacuum", "apt_clean", "docker_builder_prune", "docker_image_prune", "pkg_cache_clean", "tmp_stale_clean") {
				return "", fmt.Errorf("unsupported clean_cache op %q", p.Op)
			}
			target := strings.TrimSpace(p.Target)
			if target == "" {
				switch op {
				case "journal_vacuum":
					target = "/var/log/journal"
				case "apt_clean":
					target = "/var/cache/apt/archives"
				case "docker_builder_prune":
					target = "docker:build_cache"
				case "docker_image_prune":
					target = "docker:unused_images"
				case "tmp_stale_clean":
					target = "/tmp"
				}
			}
			if op == "pkg_cache_clean" {
				cleanTarget, ok := isAllowedPkgCachePath(target)
				if !ok {
					return "", fmt.Errorf("pkg_cache_clean target %q is not an allowlisted cache path", target)
				}
				target = cleanTarget
			} else if op == "tmp_stale_clean" {
				cleanTarget := filepath.Clean(target)
				if cleanTarget != "/tmp" && cleanTarget != "/var/tmp" {
					return "", fmt.Errorf("tmp_stale_clean target must be /tmp or /var/tmp, got %q", target)
				}
				target = cleanTarget
			}

			statMount := "/"
			if strings.HasPrefix(target, "/") {
				statMount = target
			} else if strings.HasPrefix(target, "docker:") {
				statMount = env.detectDockerRootDir(ctx)
			}
			before := readRootFSInfo(statMount).FreeBytes
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "clean_cache", target,
					map[string]any{"op": op, "target": target, "keep_mb": p.KeepMB, "min_age_days": p.MinAgeDays},
					map[string]any{"op": op, "target": target, "before_free_bytes": before, "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing clean_cache without audit record): %w", jErr)
				}
			}

			var outStr string
			var execErr error
			switch op {
			case "journal_vacuum":
				keepMB := p.KeepMB
				if keepMB <= 0 {
					keepMB = defaultJournalKeepMB
				}
				if keepMB < minJournalKeepMB {
					keepMB = minJournalKeepMB
				}
				if keepMB > maxJournalKeepMB {
					keepMB = maxJournalKeepMB
				}
				out, err := env.run(ctx, "journalctl", fmt.Sprintf("--vacuum-size=%dM", keepMB))
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "apt_clean":
				out, err := env.run(ctx, "apt-get", "clean")
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "docker_builder_prune":
				out, err := env.run(ctx, "docker", "builder", "prune", "-af")
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "docker_image_prune":
				out, err := env.run(ctx, "docker", "image", "prune", "-f")
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "pkg_cache_clean":
				removed, err := cleanAllowedPkgCacheWithRoot(ctx, deps.CacheFSRoot, target)
				outStr = fmt.Sprintf("removed %d entries inside %s", removed, target)
				execErr = err
			case "tmp_stale_clean":
				removed, skipped, err := cleanStaleTmpWithRoot(ctx, deps.CacheFSRoot, target, p.MinAgeDays)
				outStr = fmt.Sprintf("removed %d stale files from %s (skipped %d open/protected)", removed, target, skipped)
				execErr = err
			}

			if execErr != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return outStr, fmt.Errorf("clean_cache %s failed: %w", op, execErr)
			}

			after := readRootFSInfo(statMount).FreeBytes
			var freed uint64
			if after > before {
				freed = after - before
			}
			return mustJSON(map[string]any{
				"action_id":         recordID(rec),
				"action_record":     rec,
				"op":                op,
				"target":            target,
				"before_free_bytes": before,
				"after_free_bytes":  after,
				"freed_bytes":       freed,
				"output":            outStr,
			}), nil
		},
	})
}

func registerPatchPackageActionTool(r core.ToolRegistry, deps Deps, env execEnv) {
	// 11. patch_package (targeted non-removing upgrade for an installed package via apt-get / apk / dnf / yum)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "patch_package",
			Description: "Upgrade a single installed OS package (resolving Debian/Ubuntu source packages to installed binary packages) via apt-get (--only-upgrade --no-remove), apk upgrade --no-cache, or dnf/yum upgrade -y.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"package":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["package"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Package    string `json:"package"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			pkg := strings.TrimSpace(p.Package)
			if !policy.IsValidPackageName(pkg) {
				return "", fmt.Errorf("invalid package name %q", p.Package)
			}
			if policy.IsKernelPackageName(pkg) {
				return "", fmt.Errorf("patch_package %s refused: kernel package requires manual maintenance upgrade & host reboot", pkg)
			}
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("patch_package", pkg, map[string]any{"package": pkg}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}

			cmdCtx := ctx
			if _, hasDeadline := cmdCtx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				cmdCtx, cancel = context.WithTimeout(ctx, defaultPatchPackageTimeout)
				defer cancel()
			}

			// Determine package manager and fail CLOSED if package is not installed BEFORE journaling.
			pkgMgr := ""
			var targets []string
			switch {
			case env.hasBin("apt-get"):
				pkgMgr = "apt-get"
				resolved, rErr := env.resolveAptTargets(cmdCtx, pkg)
				if rErr != nil || len(resolved) == 0 {
					return "", fmt.Errorf("patch_package %s refused (fail-closed): %w", pkg, rErr)
				}
				for _, tgt := range resolved {
					if policy.IsKernelPackageName(tgt) {
						return "", fmt.Errorf("patch_package %s refused: resolved kernel package %q requires manual maintenance upgrade & host reboot", pkg, tgt)
					}
				}
				targets = resolved
			case env.hasBin("apk"):
				pkgMgr = "apk"
				if _, err := env.run(cmdCtx, "apk", "info", "-e", "--", pkg); err != nil {
					return "", fmt.Errorf("patch_package %s refused: package not installed in apk (%w)", pkg, err)
				}
				targets = []string{pkg}
			case env.hasBin("dnf"):
				pkgMgr = "dnf"
				if _, err := env.run(cmdCtx, "rpm", "-q", "--", pkg); err != nil {
					return "", fmt.Errorf("patch_package %s refused: package not installed in rpm (%w)", pkg, err)
				}
				targets = []string{pkg}
			case env.hasBin("yum"):
				pkgMgr = "yum"
				if _, err := env.run(cmdCtx, "rpm", "-q", "--", pkg); err != nil {
					return "", fmt.Errorf("patch_package %s refused: package not installed in rpm (%w)", pkg, err)
				}
				targets = []string{pkg}
			default:
				return "", fmt.Errorf("no supported package manager (apt-get/apk/dnf/yum) available")
			}

			for _, tgt := range targets {
				if ownsBoot, bErr := policy.PackageOwnsBootFiles(cmdCtx, pkgMgr, tgt); bErr == nil && ownsBoot {
					return "", fmt.Errorf("patch_package %s refused: package %q owns files under /boot/ and requires manual maintenance upgrade & host reboot", pkg, tgt)
				} else if bErr != nil && cmdCtx.Err() != nil {
					return "", fmt.Errorf("patch_package %s aborted during /boot/ ownership check: %w", pkg, cmdCtx.Err())
				}
			}

			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "patch_package", pkg,
					map[string]any{"package": pkg, "package_manager": pkgMgr},
					map[string]any{"package": pkg, "package_manager": pkgMgr, "resolved_packages": targets, "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing patch_package without audit record): %w", jErr)
				}
			}

			failAction := func(outStr string, err error) (string, error) {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return outStr, fmt.Errorf("patch_package %s failed: %w", pkg, err)
			}

			var out []byte
			var err error
			switch pkgMgr {
			case "apt-get":
				updCtx, cancelUpd := context.WithTimeout(cmdCtx, 30*time.Second)
				updOut, updErr := env.runPkgMgr(updCtx, "env",
					"DEBIAN_FRONTEND=noninteractive",
					"apt-get", "update", "-qq",
					"-o", "DPkg::Lock::Timeout=15",
				)
				cancelUpd()
				if updErr != nil {
					return failAction(strings.TrimSpace(string(updOut)), fmt.Errorf("apt-get update failed: %w", updErr))
				}

				// Re-verify post-update dependency resolution BEFORE applying real install (eliminates update TOCTOU).
				simArgs := append([]string{
					"LC_ALL=C",
					"DEBIAN_FRONTEND=noninteractive",
					"apt-get", "install", "--simulate", "--only-upgrade", "--no-remove",
					"-o", "DPkg::Lock::Timeout=15",
					"--",
				}, targets...)
				simOut, simErr := env.runPkgMgr(cmdCtx, "env", simArgs...)
				simOutStr := strings.TrimSpace(string(simOut))
				if simErr != nil || AptSimulateOutputHasRemovalOrError(simOutStr) {
					return failAction(simOutStr, fmt.Errorf("post-update dry-run refused upgrade (conflicts or removals): %v", simErr))
				}

				cmdArgs := []string{
					"LC_ALL=C",
					"DEBIAN_FRONTEND=noninteractive",
					"UCF_FORCE_CONFFOLD=1",
					"APT_LISTCHANGES_FRONTEND=none",
					"NEEDRESTART_MODE=l",
					"apt-get", "install", "-y", "--only-upgrade", "--no-remove",
					"-o", "DPkg::Lock::Timeout=15",
					"-o", "Dpkg::Options::=--force-confdef",
					"-o", "Dpkg::Options::=--force-confold",
					"--",
				}
				cmdArgs = append(cmdArgs, targets...)
				out, err = env.runPkgMgr(cmdCtx, "env", cmdArgs...)
			case "apk":
				simOut, simErr := env.runPkgMgr(cmdCtx, "env", "LC_ALL=C", "apk", "upgrade", "--simulate", "--no-cache", "--", pkg)
				simOutStr := strings.TrimSpace(string(simOut))
				if simErr != nil || APKSimulateHasDeletion(simOutStr) {
					return failAction(simOutStr, fmt.Errorf("apk pre-apply simulate refused upgrade: %v", simErr))
				}
				out, err = env.runPkgMgr(cmdCtx, "env", "LC_ALL=C", "apk", "upgrade", "--no-cache", "--", pkg)
			case "dnf", "yum":
				simOut, simErr := env.runPkgMgr(cmdCtx, "env", "LC_ALL=C", pkgMgr, "upgrade", "--assumeno", "--", pkg)
				simOutStr := strings.TrimSpace(string(simOut))
				if RPMSimulateHasRemovalOrError(simOutStr, simErr) {
					return failAction(simOutStr, fmt.Errorf("%s pre-apply simulate refused upgrade (conflicts or removals): %v", pkgMgr, simErr))
				}
				out, err = env.runPkgMgr(cmdCtx, "env", "LC_ALL=C", pkgMgr, "upgrade", "-y", "--setopt=clean_requirements_on_remove=False", "--", pkg)
			}

			outStr := strings.TrimSpace(string(out))
			if err != nil {
				return failAction(outStr, err)
			}
			lowerOut := strings.ToLower(outStr)
			upgraded := !strings.Contains(lowerOut, "0 upgraded") && !strings.Contains(lowerOut, "nothing to do")
			return mustJSON(map[string]any{
				"action_id":         recordID(rec),
				"action_record":     rec,
				"package":           pkg,
				"package_manager":   pkgMgr,
				"resolved_packages": targets,
				"upgraded":          upgraded,
				"output":            outStr,
			}), nil
		},
	})
}

// AptSimulateOutputHasRemovalOrError reports whether apt-get --simulate output indicates
// any package removal or dependency resolution error.
func AptSimulateOutputHasRemovalOrError(outStr string) bool {
	for _, rawLine := range strings.Split(outStr, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Remv ") || strings.HasPrefix(line, "E:") {
			return true
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "unmet dependencies") ||
			strings.Contains(lower, "broken packages") ||
			strings.Contains(lower, "unable to correct problems") {
			return true
		}
	}
	return false
}

// APKSimulateHasDeletion reports whether apk upgrade --simulate output proposes deleting/purging packages.
func APKSimulateHasDeletion(outStr string) bool {
	for _, rawLine := range strings.Split(outStr, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "Deleting ") ||
			strings.HasPrefix(line, "Purging ") ||
			strings.Contains(line, ") Deleting ") ||
			strings.Contains(line, ") Purging ") {
			return true
		}
	}
	return false
}

// RPMSimulateHasRemovalOrError reports whether dnf/yum --assumeno output proposes removals,
// replacements, downgrades, or dependency errors.
func RPMSimulateHasRemovalOrError(outStr string, simErr error) bool {
	lower := strings.ToLower(outStr)
	for _, rawLine := range strings.Split(lower, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		for _, badHeader := range []string{
			"removing:",
			"removing dependent packages:",
			"removing unused dependencies:",
			"replacing:",
			"downgrading:",
		} {
			if strings.HasPrefix(line, badHeader) {
				return true
			}
		}
	}
	if strings.Contains(lower, "error:") ||
		strings.Contains(lower, "problem:") ||
		strings.Contains(lower, "conflicting requests") {
		return true
	}
	return simErr != nil && !strings.Contains(lower, "operation aborted")
}

const (
	maxResolvedAptTargets      = 64
	maxBatchResolvedAptTargets = 128
)

func isInstalledDPKGStatus(status string) bool {
	s := strings.TrimSpace(status)
	if s == "install ok installed" || s == "hold ok installed" || strings.HasSuffix(s, " ok installed") {
		return true
	}
	return len(s) >= 2 && s[1] == 'i' && (s[0] == 'i' || s[0] == 'h')
}

// ResolveAptTargets maps a Debian/Ubuntu package name (which may be a source package
// like "glibc" or "brotli" from OSV advisories) to up to 64 installed binary packages.
// FAILS CLOSED if dpkg-query fails or pkg does not exactly match an installed binary or
// source package (NEVER falls back to raw []string{pkg}).
func ResolveAptTargets(ctx context.Context, pkg string) ([]string, error) {
	return (execEnv{}).resolveAptTargets(ctx, pkg)
}

func (e execEnv) resolveAptTargets(ctx context.Context, pkg string) ([]string, error) {
	pkg = strings.TrimSpace(pkg)
	if !policy.IsValidPackageName(pkg) {
		return nil, fmt.Errorf("invalid package name %q", pkg)
	}
	resolved, _, err := e.resolveAptTargetsBatchStrict(ctx, []string{pkg})
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("package %q does not match any installed binary or source package in dpkg-query", pkg)
	}
	return resolved, nil
}

// ResolveAptTargetsBatch resolves one or more Debian/Ubuntu package or source package names
// to installed binary packages in a single dpkg-query call.
func ResolveAptTargetsBatch(ctx context.Context, pkgs []string) ([]string, []string) {
	resolved, mappings, _ := ResolveAptTargetsBatchStrict(ctx, pkgs)
	return resolved, mappings
}

// ResolveAptTargetsBatchStrict resolves one or more Debian/Ubuntu package or source package names
// to installed binary packages in a single dpkg-query call, returning an error if dpkg-query fails.
func ResolveAptTargetsBatchStrict(ctx context.Context, pkgs []string) ([]string, []string, error) {
	return (execEnv{}).resolveAptTargetsBatchStrict(ctx, pkgs)
}

func (e execEnv) resolveAptTargetsBatchStrict(ctx context.Context, pkgs []string) ([]string, []string, error) {
	if len(pkgs) == 0 {
		return nil, nil, nil
	}
	out, err := e.run(ctx, "dpkg-query", "-W", "-f=${Status}\t${Package}\t${Source}\n")
	if err != nil {
		return nil, nil, fmt.Errorf("dpkg-query failed: %w", err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil, fmt.Errorf("dpkg-query returned empty package inventory")
	}
	byBin := make(map[string]struct{})
	bySrc := make(map[string][]string)
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		if !isInstalledDPKGStatus(parts[0]) {
			continue
		}
		binName := strings.TrimSpace(parts[1])
		if binName == "" || !policy.IsValidPackageName(binName) {
			continue
		}
		byBin[binName] = struct{}{}
		if len(parts) >= 3 {
			src := strings.TrimSpace(parts[2])
			if idx := strings.IndexByte(src, ' '); idx > 0 {
				src = strings.TrimSpace(src[:idx])
			}
			if src != "" {
				bySrc[src] = append(bySrc[src], binName)
			}
		}
	}

	var allResolved []string
	var mappings []string
	seenGlobal := make(map[string]struct{})

	for _, pkg := range pkgs {
		var matches []string
		seenPkg := make(map[string]struct{})
		if _, ok := byBin[pkg]; ok {
			seenPkg[pkg] = struct{}{}
			matches = append(matches, pkg)
		}
		for _, binName := range bySrc[pkg] {
			if _, dup := seenPkg[binName]; dup {
				continue
			}
			if len(matches) >= maxResolvedAptTargets {
				break
			}
			seenPkg[binName] = struct{}{}
			matches = append(matches, binName)
		}
		if len(matches) == 0 {
			continue
		}
		if len(matches) > 1 || matches[0] != pkg {
			mappings = append(mappings, fmt.Sprintf("%s->%s", pkg, strings.Join(matches, ",")))
		}
		for _, m := range matches {
			if _, dup := seenGlobal[m]; dup {
				continue
			}
			if len(allResolved) >= maxBatchResolvedAptTargets {
				break
			}
			seenGlobal[m] = struct{}{}
			allResolved = append(allResolved, m)
		}
	}
	return allResolved, mappings, nil
}

const defaultPatchPackageTimeout = 5 * time.Minute

// RegisterDefaultReverters registers rollback handlers for all reversible host actions,
// enforcing PolicyGuard and anti-lockout invariants on every snapshot before reverting.
func RegisterDefaultReverters(j *policy.Journal, guard core.PolicyGuard) {
	RegisterDefaultRevertersWithDeps(j, Deps{Guard: guard})
}

// RegisterDefaultRevertersWithDeps registers rollback handlers using custom Deps hooks
// (e.g. from execd.NewPrivilegedRegistry) while enforcing PolicyGuard on every reverter.
func RegisterDefaultRevertersWithDeps(j *policy.Journal, deps Deps) {
	if j == nil {
		return
	}
	guard := deps.Guard
	env := newExecEnv(deps)

	registerFirewallReverter(j, guard, env)

	j.RegisterReverter("freeze_process", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			PID       int    `json:"pid"`
			Op        string `json:"op"`
			Name      string `json:"name"`
			StartTime uint64 `json:"starttime"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.PID <= 1 {
			return fmt.Errorf("%w: invalid pid %d in freeze_process snapshot", policy.ErrActionNotUndoable, snap.PID)
		}
		if snap.Op != "freeze" && snap.Op != "resume" {
			return fmt.Errorf("%w: unsupported freeze_process op %q in snapshot", policy.ErrActionNotUndoable, snap.Op)
		}
		if guard != nil {
			if err := guard.CheckAction("freeze_process", strconv.Itoa(snap.PID), map[string]any{"pid": snap.PID, "op": "resume", "name": snap.Name}); err != nil {
				return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
			}
			if guard.IsProtectedProcess(snap.PID, snap.Name, false) {
				return fmt.Errorf("%w: policy denied: refusing to signal protected process pid=%d", policy.ErrActionNotUndoable, snap.PID)
			}
		}
		if snap.Op == "freeze" {
			if snap.StartTime == 0 {
				return fmt.Errorf("%w: freeze_process snapshot for pid %d missing starttime; refusing SIGCONT", policy.ErrActionNotUndoable, snap.PID)
			}
			if err := sendVerifiedSignalWithProcRoot(procRootForGuard(guard), snap.PID, snap.StartTime, syscall.SIGCONT); err != nil {
				if errors.Is(err, errPIDVerificationFailed) || errors.Is(err, errPIDReused) {
					return fmt.Errorf("%w: %v", policy.ErrActionNotUndoable, err)
				}
				return err
			}
		}
		return nil
	})

	j.RegisterReverter("systemd_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Unit        string `json:"unit"`
			PrevState   string `json:"prev_state"`
			PrevEnabled string `json:"prev_enabled"`
			Op          string `json:"op"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.Op == "restart" {
			return fmt.Errorf("%w: systemd restart is not reversible", policy.ErrActionNotUndoable)
		}
		unit := strings.TrimSpace(snap.Unit)
		if !policy.IsAllowedSystemdActionUnit(unit) {
			return fmt.Errorf("%w: invalid systemd unit in snapshot: %q", policy.ErrActionNotUndoable, snap.Unit)
		}
		var revertOp string
		switch snap.Op {
		case "stop":
			revertOp = "start"
		case "start":
			revertOp = "stop"
		case "disable":
			revertOp = "enable"
		case "enable":
			revertOp = "disable"
		default:
			return fmt.Errorf("%w: unsupported systemd_action op in snapshot: %q", policy.ErrActionNotUndoable, snap.Op)
		}

		// Re-validate BOTH original snapshot op and the revert op through PolicyGuard
		// plus fail-closed systemd alias resolution BEFORE executing any systemctl mutation.
		if guard != nil {
			if err := guard.CheckAction("systemd_action", unit, map[string]any{"op": snap.Op, "unit": unit}); err != nil {
				return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
			}
			if err := guard.CheckAction("systemd_action", unit, map[string]any{"op": revertOp, "unit": unit}); err != nil {
				return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
			}
		}
		showOut, showErr := env.run(ctx, "systemctl", "show", "--property=Id,Names", "--value", "--", unit)
		if showErr != nil {
			return fmt.Errorf("%w: policy denied: %w: refusing to revert systemd unit %q (alias resolution failed: %v)", policy.ErrActionNotUndoable, policy.ErrAntiLockout, unit, showErr)
		}
		resolvedID, resolvedNames := policy.ParseSystemdShowOutput(string(showOut))
		if err := policy.CheckResolvedSystemdUnit(snap.Op, unit, resolvedID, resolvedNames); err != nil {
			return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
		}
		if err := policy.CheckResolvedSystemdUnit(revertOp, unit, resolvedID, resolvedNames); err != nil {
			return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
		}

		switch snap.Op {
		case "stop":
			if snap.PrevState == "active" {
				_, err := env.run(ctx, "systemctl", "start", unit)
				return err
			}
		case "start":
			if snap.PrevState == "inactive" || snap.PrevState == "failed" || snap.PrevState == "dead" {
				_, err := env.run(ctx, "systemctl", "stop", unit)
				return err
			}
		case "disable":
			if snap.PrevEnabled == "enabled" {
				_, err := env.run(ctx, "systemctl", "enable", unit)
				return err
			}
			if snap.PrevEnabled == "enabled-runtime" {
				// Preserve runtime-only enablement without converting to permanent `enable`.
				_, err := env.run(ctx, "systemctl", "enable", "--runtime", unit)
				return err
			}
		case "enable":
			if snap.PrevEnabled == "disabled" {
				_, err := env.run(ctx, "systemctl", "disable", unit)
				return err
			}
			if snap.PrevEnabled == "enabled-runtime" {
				if _, err := env.run(ctx, "systemctl", "disable", unit); err != nil {
					return err
				}
				_, err := env.run(ctx, "systemctl", "enable", "--runtime", unit)
				return err
			}
		}
		return nil
	})

	j.RegisterReverter("docker_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Container string `json:"container"`
			Op        string `json:"op"`
			PrevState string `json:"prev_state"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.Op == "restart" {
			return fmt.Errorf("%w: docker restart is not reversible", policy.ErrActionNotUndoable)
		}
		container := strings.TrimSpace(snap.Container)
		if container == "" || strings.HasPrefix(container, "-") {
			return fmt.Errorf("%w: invalid docker container in snapshot: %q", policy.ErrActionNotUndoable, snap.Container)
		}
		var revertOp string
		switch snap.Op {
		case "stop":
			revertOp = "start"
		case "start":
			revertOp = "stop"
		case "pause":
			revertOp = "unpause"
		default:
			return fmt.Errorf("%w: unsupported docker_action op in snapshot: %q", policy.ErrActionNotUndoable, snap.Op)
		}

		selfCID := ""
		if selfContainerIDFn != nil {
			selfCID = selfContainerIDFn()
		}
		if policy.IsProtectedDockerTarget(container, selfCID) {
			return fmt.Errorf("%w: policy denied: %w: refusing to revert protected container %q", policy.ErrActionNotUndoable, policy.ErrAntiLockout, container)
		}
		if guard != nil {
			if err := guard.CheckAction("docker_action", container, map[string]any{"op": snap.Op, "container": container}); err != nil {
				return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
			}
			if err := guard.CheckAction("docker_action", container, map[string]any{"op": revertOp, "container": container}); err != nil {
				return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
			}
		}
		if revertOp == "stop" {
			meta, inspectErr := env.inspectDockerContainer(ctx, container)
			if inspectErr != nil || !meta.inspected {
				return fmt.Errorf("%w: policy denied: %w: refusing to stop unverified container %q during revert (docker inspect failed: %v)", policy.ErrActionNotUndoable, policy.ErrAntiLockout, container, inspectErr)
			}
			if policy.IsProtectedDockerMeta(meta.name, meta.image, meta.id, selfCID) {
				return fmt.Errorf("%w: policy denied: %w: refusing to stop protected container %q during revert", policy.ErrActionNotUndoable, policy.ErrAntiLockout, container)
			}
		}

		prev := strings.ToLower(strings.TrimSpace(snap.PrevState))
		switch snap.Op {
		case "stop":
			if prev == "" || prev == "running" || prev == "restarting" {
				_, err := env.run(ctx, "docker", "start", container)
				return err
			}
		case "start":
			if prev != "running" {
				_, err := env.run(ctx, "docker", "stop", container)
				return err
			}
		case "pause":
			if prev != "paused" {
				_, err := env.run(ctx, "docker", "unpause", container)
				return err
			}
		}
		return nil
	})

	j.RegisterReverter("crowdsec_ban", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			IP          string `json:"ip"`
			Preexisting bool   `json:"preexisting"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		canonical, isCIDR, _, ok := policy.NormalizeBlockTarget(snap.IP)
		if !ok {
			return fmt.Errorf("%w: invalid IP in crowdsec_ban snapshot: %q", policy.ErrActionNotUndoable, snap.IP)
		}
		if guard != nil {
			if err := guard.CheckAction("crowdsec_ban", canonical, map[string]any{"ip": canonical}); err != nil {
				return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
			}
		}
		if snap.Preexisting {
			// Operator already had a CrowdSec ban for this IP before vigil ran; do not delete it.
			return nil
		}
		if _, err := env.look("cscli"); err != nil {
			return fmt.Errorf("cscli not available to revert ban for %s", canonical)
		}
		flag := "--ip"
		if isCIDR {
			flag = "--range"
		}
		_, err := env.run(ctx, "cscli", "decisions", "delete", flag, canonical)
		return err
	})
}
