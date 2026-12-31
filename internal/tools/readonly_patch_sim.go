package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"vigil/internal/actions"
	"vigil/internal/core"
	"vigil/internal/policy"
)

const (
	defaultSimulatePatchTimeout = 45 * time.Second
	maxSimulateReverseDeps      = 20
	maxSimulateExcerptChars     = 1800
)

var (
	reAptInstUpgrade = regexp.MustCompile(`^Inst\s+(\S+)\s+\[([^\]]+)\]\s+\((\S+)`)
	reAptInstNew     = regexp.MustCompile(`^Inst\s+(\S+)\s+\((\S+)`)
	reAptRemvLine    = regexp.MustCompile(`^Remv\s+(\S+)`)
	reApkUpgrading   = regexp.MustCompile(`^Upgrading\s+(\S+)\s+\(([^->\s]+)\s*->\s*([^)\s]+)`)
	reApkDeleting    = regexp.MustCompile(`^Deleting\s+(\S+)`)
)

// IsKernelPackageName delegates to policy.IsKernelPackageName so simulation and
// runtime execution enforce the exact same kernel-package refusal set.
func IsKernelPackageName(pkg string) bool {
	return policy.IsKernelPackageName(pkg)
}

func hasBin(name string) bool {
	_, err := actions.LookPath(name)
	return err == nil
}

func decodeStrictLowerJSON(raw json.RawMessage, dst any) error {
	_, canonical, err := policy.DecodeStrictLowerArgs(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(canonical, dst)
}

func registerSimulatePackagePatchTool(r *Registry, deps Deps) {
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "simulate_package_patch",
			Description: "Read-only dry-run of an OS package upgrade via apt-get --simulate / apk --simulate / dnf --assumeno, collecting candidate versions, package removals, installed reverse dependencies, and affected running services.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"package":{"type":"string","description":"package or Debian/Ubuntu source package name"},
					"service":{"type":"string","description":"optional linked service name"},
					"target_version":{"type":"string","description":"optional expected upstream patch version"}
				},
				"required":["package"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Package       string `json:"package"`
				Service       string `json:"service"`
				TargetVersion string `json:"target_version"`
			}
			if err := decodeStrictLowerJSON(args, &p); err != nil {
				return "", err
			}
			sim, err := simulatePackagePatch(ctx, deps, p.Package, p.Service, p.TargetVersion)
			if err != nil {
				return "", err
			}
			return mustJSON(sim), nil
		},
	})
}

func simulatePackagePatch(ctx context.Context, deps Deps, rawPkg, linkedService, targetVersion string) (*core.VulnPatchSimulation, error) {
	pkg := strings.TrimSpace(rawPkg)
	if !policy.IsValidPackageName(pkg) {
		return nil, fmt.Errorf("invalid package name %q", rawPkg)
	}
	if deps.Guard != nil {
		if err := deps.Guard.CheckAction("patch_package", pkg, map[string]any{"package": pkg}); err != nil {
			return nil, fmt.Errorf("policy denied: %w", err)
		}
	}

	sim := &core.VulnPatchSimulation{
		Package:           pkg,
		InstalledVersions: make(map[string]string),
		CandidateVersions: make(map[string]string),
	}

	if IsKernelPackageName(pkg) {
		sim.IsKernel = true
		sim.RequiresReboot = true
		sim.CanPatch = false
		sim.BlockReason = "Kernel upgrade installs a new kernel image and requires a planned host reboot; vigil refuses blind live kernel upgrades."
		sim.BreakingRisks = []string{
			"Kernel security fixes do not take effect until the host reboots into the new kernel image.",
		}
		return sim, nil
	}

	cmdCtx := ctx
	if _, hasDeadline := cmdCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		cmdCtx, cancel = context.WithTimeout(ctx, defaultSimulatePatchTimeout)
		defer cancel()
	}

	switch {
	case hasBin("apt-get"):
		sim.PackageManager = "apt-get"
		simulateAptPatch(cmdCtx, sim, pkg, strings.TrimSpace(targetVersion))
	case hasBin("apk"):
		sim.PackageManager = "apk"
		simulateApkPatch(cmdCtx, sim, pkg, strings.TrimSpace(targetVersion))
	case hasBin("dnf"):
		sim.PackageManager = "dnf"
		simulateDNFOrYumPatch(cmdCtx, sim, "dnf", pkg, strings.TrimSpace(targetVersion))
	case hasBin("yum"):
		sim.PackageManager = "yum"
		simulateDNFOrYumPatch(cmdCtx, sim, "yum", pkg, strings.TrimSpace(targetVersion))
	default:
		sim.CanPatch = false
		sim.BlockReason = "No supported OS package manager (apt-get/apk/dnf/yum) available."
		return sim, nil
	}

	enrichBlastRadius(deps, sim, pkg, linkedService)

	if deps.Redactor != nil && sim.DryRunExcerpt != "" {
		sim.DryRunExcerpt, _ = deps.Redactor.Redact(sim.DryRunExcerpt)
	}
	if len(sim.DryRunExcerpt) > maxSimulateExcerptChars {
		sim.DryRunExcerpt = strings.TrimSpace(sim.DryRunExcerpt[:maxSimulateExcerptChars]) + "\n... [truncated]"
	}
	if len(sim.InstalledVersions) == 0 {
		sim.InstalledVersions = nil
	}
	if len(sim.CandidateVersions) == 0 {
		sim.CandidateVersions = nil
	}
	return sim, nil
}

func markBootFileKernelBlock(sim *core.VulnPatchSimulation, pkg string) {
	sim.IsKernel = true
	sim.RequiresReboot = true
	sim.CanPatch = false
	sim.BlockReason = fmt.Sprintf("Package %q owns files under /boot/ and requires a planned maintenance upgrade & host reboot; vigil refuses blind live boot/kernel upgrades.", pkg)
	sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
		"Packages modifying /boot/ (kernel images, initramfs, or bootloader files) require a planned maintenance window and host reboot.")
}

func simulateAptPatch(ctx context.Context, sim *core.VulnPatchSimulation, pkg, targetVersion string) {
	resolved, rErr := actions.ResolveAptTargets(ctx, pkg)
	if rErr != nil || len(resolved) == 0 {
		sim.CanPatch = false
		sim.BlockReason = "Package is not installed or managed by apt/dpkg (likely a language runtime, vendored library, or container dependency); update via its runtime or image."
		if rErr != nil {
			sim.DryRunExcerpt = rErr.Error()
		}
		return
	}
	sim.ResolvedPackages = resolved

	for _, tgt := range resolved {
		if IsKernelPackageName(tgt) {
			sim.IsKernel = true
			sim.RequiresReboot = true
			sim.CanPatch = false
			sim.BlockReason = fmt.Sprintf("Resolved kernel package %q installs a new kernel image and requires a planned host reboot; vigil refuses blind live kernel upgrades.", tgt)
			sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
				"Kernel security fixes do not take effect until the host reboots into the new kernel image.")
			return
		}
		if ownsBoot, bErr := policy.PackageOwnsBootFiles(ctx, "apt-get", tgt); bErr == nil && ownsBoot {
			markBootFileKernelBlock(sim, tgt)
			return
		}
	}

	// Query local apt-cache policy for Installed / Candidate versions under C locale.
	if hasBin("apt-cache") {
		polArgs := append([]string{"LC_ALL=C", "apt-cache", "policy", "--"}, resolved...)
		if polOut, polErr := actions.RunCmd(ctx, "env", polArgs...); polErr == nil {
			parseAptPolicyVersions(string(polOut), sim.InstalledVersions, sim.CandidateVersions)
		}
	}

	simArgs := []string{
		"LC_ALL=C",
		"DEBIAN_FRONTEND=noninteractive",
		"apt-get", "install", "--simulate", "--only-upgrade", "--no-remove", "--",
	}
	simArgs = append(simArgs, resolved...)
	out, simErr := actions.RunCmd(ctx, "env", simArgs...)
	outStr := strings.TrimSpace(string(out))
	sim.DryRunExcerpt = outStr

	var hasConflict bool
	for _, rawLine := range strings.Split(outStr, "\n") {
		line := strings.TrimSpace(rawLine)
		if m := reAptInstUpgrade.FindStringSubmatch(line); len(m) == 4 {
			binPkg, oldVer, newVer := m[1], m[2], m[3]
			sim.UpgradedPackages = appendUniqueStr(sim.UpgradedPackages, binPkg)
			if sim.InstalledVersions[binPkg] == "" {
				sim.InstalledVersions[binPkg] = oldVer
			}
			sim.CandidateVersions[binPkg] = newVer
			if detectMajorVersionJump(oldVer, newVer) {
				sim.MajorVersionJump = true
			}
			continue
		}
		if m := reAptInstNew.FindStringSubmatch(line); len(m) == 3 {
			binPkg := m[1]
			sim.NewlyInstalled = appendUniqueStr(sim.NewlyInstalled, binPkg)
			continue
		}
		if m := reAptRemvLine.FindStringSubmatch(line); len(m) == 2 {
			sim.RemovedPackages = appendUniqueStr(sim.RemovedPackages, m[1])
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(line, "E:") ||
			strings.Contains(lower, "unmet dependencies") ||
			strings.Contains(lower, "broken packages") ||
			strings.Contains(lower, "unable to correct problems") {
			hasConflict = true
		}
	}

	for binPkg, instVer := range sim.InstalledVersions {
		if candVer := sim.CandidateVersions[binPkg]; candVer != "" && candVer != "(none)" && candVer != instVer {
			if detectMajorVersionJump(instVer, candVer) {
				sim.MajorVersionJump = true
			}
		}
	}

	switch {
	case len(sim.RemovedPackages) > 0 || hasConflict || simErr != nil:
		sim.CanPatch = false
		if len(sim.RemovedPackages) > 0 {
			sim.BlockReason = fmt.Sprintf("apt --simulate proposes removing %d package(s) (%s), which is refused under --no-remove.", len(sim.RemovedPackages), strings.Join(sim.RemovedPackages, ", "))
		} else if simErr != nil && outStr == "" {
			sim.BlockReason = fmt.Sprintf("apt --simulate failed: %v", simErr)
		} else {
			sim.BlockReason = "apt --simulate reported unresolved dependency conflicts."
		}
	case len(sim.UpgradedPackages) > 0:
		sim.CanPatch = true
	default:
		if hasNewerCandidate(sim.InstalledVersions, sim.CandidateVersions, targetVersion) {
			sim.CanPatch = true
			sim.CacheMayBeStale = true
		} else {
			sim.AlreadyLatest = true
			sim.CanPatch = false
			sim.BlockReason = "Installed OS packages are already at the latest candidate version."
		}
	}

	if hasBin("apt-cache") {
		rdArgs := append([]string{"LC_ALL=C", "apt-cache", "rdepends", "--installed", "--"}, resolved...)
		if rdOut, rdErr := actions.RunCmd(ctx, "env", rdArgs...); rdErr == nil {
			sim.ReverseDeps = parseAptReverseDeps(string(rdOut), resolved, maxSimulateReverseDeps)
		}
	}
}

func simulateApkPatch(ctx context.Context, sim *core.VulnPatchSimulation, pkg, targetVersion string) {
	if _, err := actions.RunCmd(ctx, "apk", "info", "-e", "--", pkg); err != nil {
		sim.CanPatch = false
		sim.BlockReason = "Package is not installed or managed by apk."
		return
	}
	sim.ResolvedPackages = []string{pkg}
	if ownsBoot, bErr := policy.PackageOwnsBootFiles(ctx, "apk", pkg); bErr == nil && ownsBoot {
		markBootFileKernelBlock(sim, pkg)
		return
	}
	out, err := actions.RunCmd(ctx, "env", "LC_ALL=C", "apk", "upgrade", "--simulate", "--", pkg)
	outStr := strings.TrimSpace(string(out))
	sim.DryRunExcerpt = outStr
	for _, rawLine := range strings.Split(outStr, "\n") {
		line := strings.TrimSpace(rawLine)
		if m := reApkUpgrading.FindStringSubmatch(line); len(m) == 4 {
			sim.UpgradedPackages = appendUniqueStr(sim.UpgradedPackages, m[1])
			sim.InstalledVersions[m[1]] = m[2]
			sim.CandidateVersions[m[1]] = m[3]
			if detectMajorVersionJump(m[2], m[3]) {
				sim.MajorVersionJump = true
			}
		} else if m := reApkDeleting.FindStringSubmatch(line); len(m) == 2 {
			sim.RemovedPackages = appendUniqueStr(sim.RemovedPackages, m[1])
		}
	}
	if len(sim.RemovedPackages) > 0 || err != nil {
		sim.CanPatch = false
		sim.BlockReason = "apk upgrade --simulate failed or proposes package deletion."
		return
	}
	if len(sim.UpgradedPackages) > 0 {
		sim.CanPatch = true
		return
	}
	if targetVersion != "" {
		sim.CanPatch = true
		sim.CacheMayBeStale = true
		return
	}
	sim.AlreadyLatest = true
	sim.CanPatch = false
	sim.BlockReason = "Installed apk package is already up to date."
}

func simulateDNFOrYumPatch(ctx context.Context, sim *core.VulnPatchSimulation, mgr, pkg, targetVersion string) {
	if _, err := actions.RunCmd(ctx, "rpm", "-q", "--", pkg); err != nil {
		sim.CanPatch = false
		sim.BlockReason = fmt.Sprintf("Package is not installed or managed by %s/rpm.", mgr)
		return
	}
	sim.ResolvedPackages = []string{pkg}
	if ownsBoot, bErr := policy.PackageOwnsBootFiles(ctx, mgr, pkg); bErr == nil && ownsBoot {
		markBootFileKernelBlock(sim, pkg)
		return
	}
	out, err := actions.RunCmd(ctx, "env", "LC_ALL=C", mgr, "upgrade", "--assumeno", "--", pkg)
	outStr := strings.TrimSpace(string(out))
	sim.DryRunExcerpt = outStr
	lower := strings.ToLower(outStr)
	if actions.RPMSimulateHasRemovalOrError(outStr, err) {
		sim.CanPatch = false
		sim.BlockReason = fmt.Sprintf("%s upgrade --assumeno reported conflicts, removals, replacements, or downgrades.", mgr)
		return
	}
	if strings.Contains(lower, "nothing to do") {
		if targetVersion != "" {
			sim.CanPatch = true
			sim.CacheMayBeStale = true
			return
		}
		sim.AlreadyLatest = true
		sim.CanPatch = false
		sim.BlockReason = fmt.Sprintf("Installed %s package is already up to date.", mgr)
		return
	}
	if strings.Contains(lower, "upgrading:") || strings.Contains(lower, "updating:") || strings.Contains(lower, "operation aborted") {
		sim.UpgradedPackages = appendUniqueStr(sim.UpgradedPackages, pkg)
		sim.CanPatch = true
		return
	}
	sim.AlreadyLatest = true
	sim.CanPatch = false
	sim.BlockReason = fmt.Sprintf("No upgrade candidates found by %s.", mgr)
}

func parseAptPolicyVersions(out string, installed, candidate map[string]string) {
	var curPkg string
	for _, rawLine := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") && strings.HasSuffix(trimmed, ":") {
			curPkg = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if curPkg == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Installed:") {
			installed[curPkg] = strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
		} else if strings.HasPrefix(trimmed, "Candidate:") {
			candidate[curPkg] = strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
		}
	}
}

func parseAptReverseDeps(out string, resolved []string, limit int) []string {
	excl := make(map[string]struct{}, len(resolved))
	for _, p := range resolved {
		excl[strings.ToLower(strings.TrimSpace(p))] = struct{}{}
	}
	var deps []string
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(out, "\n") {
		if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") {
			continue
		}
		cand := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rawLine), "|"))
		if idx := strings.IndexByte(cand, ' '); idx > 0 {
			cand = cand[:idx]
		}
		if cand == "" || strings.EqualFold(cand, "Reverse") || strings.Contains(cand, ":") {
			continue
		}
		lower := strings.ToLower(cand)
		if _, isOwn := excl[lower]; isOwn {
			continue
		}
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		deps = append(deps, cand)
		if len(deps) >= limit {
			break
		}
	}
	sort.Strings(deps)
	return deps
}

func hasNewerCandidate(installed, candidate map[string]string, targetVersion string) bool {
	if targetVersion != "" {
		return true
	}
	for pkg, cand := range candidate {
		if cand == "" || cand == "(none)" {
			continue
		}
		if inst := installed[pkg]; inst != "" && inst != cand {
			return true
		}
	}
	return false
}

func majorNumericPrefix(ver string) string {
	v := strings.TrimSpace(ver)
	if idx := strings.IndexByte(v, ':'); idx >= 0 {
		// Include epoch so 1:3.0 vs 2:1.0 differs.
		epoch := v[:idx+1]
		rest := v[idx+1:]
		return epoch + firstVerComponent(rest)
	}
	return firstVerComponent(v)
}

func firstVerComponent(v string) string {
	end := strings.IndexAny(v, ".-+~")
	if end > 0 {
		return v[:end]
	}
	return v
}

func detectMajorVersionJump(oldVer, newVer string) bool {
	oldVer = strings.TrimSpace(oldVer)
	newVer = strings.TrimSpace(newVer)
	if oldVer == "" || newVer == "" || oldVer == "(none)" || newVer == "(none)" {
		return false
	}
	return majorNumericPrefix(oldVer) != majorNumericPrefix(newVer)
}

func enrichBlastRadius(deps Deps, sim *core.VulnPatchSimulation, pkg, linkedService string) {
	activeSet := make(map[string]struct{})
	if deps.Services != nil {
		for _, svc := range deps.Services.LatestServices() {
			if svc.Active || strings.EqualFold(svc.State, "active") {
				activeSet[strings.ToLower(strings.TrimSuffix(svc.Name, ".service"))] = struct{}{}
			}
		}
	}
	addSvc := func(name string) {
		n := strings.TrimSuffix(strings.TrimSpace(name), ".service")
		if n == "" || strings.EqualFold(n, "system") {
			return
		}
		sim.AffectedServices = appendUniqueStr(sim.AffectedServices, n)
	}
	for _, raw := range strings.Split(linkedService, ",") {
		addSvc(raw)
	}

	addActiveIfPresent := func(candidates ...string) {
		for _, c := range candidates {
			if len(activeSet) == 0 {
				addSvc(c)
				continue
			}
			if _, ok := activeSet[strings.ToLower(c)]; ok {
				addSvc(c)
			}
		}
	}

	lowerPkg := strings.ToLower(pkg)
	allTargets := append([]string{lowerPkg}, sim.ResolvedPackages...)
	isSharedLib := false
	isOpenSSH := false
	isOpenSSL := false
	isGlibc := false
	isDaemonPkg := false

	for _, t := range allTargets {
		lt := strings.ToLower(t)
		switch {
		case strings.HasPrefix(lt, "openssh"):
			isOpenSSH = true
			isDaemonPkg = true
			addActiveIfPresent("ssh", "sshd")
		case lt == "openssl" || strings.HasPrefix(lt, "libssl"):
			isOpenSSL = true
			isSharedLib = true
			addActiveIfPresent("sshd", "nginx", "caddy", "haproxy", "postgresql")
		case lt == "glibc" || strings.HasPrefix(lt, "libc6"):
			isGlibc = true
			isSharedLib = true
		case strings.HasPrefix(lt, "nginx") || strings.HasPrefix(lt, "caddy") || strings.HasPrefix(lt, "haproxy") ||
			strings.HasPrefix(lt, "postgresql") || strings.HasPrefix(lt, "redis") || strings.HasPrefix(lt, "mariadb") ||
			strings.HasPrefix(lt, "mysql") || strings.HasPrefix(lt, "docker") || strings.HasPrefix(lt, "containerd"):
			isDaemonPkg = true
			base := firstPkgStem(lt)
			addActiveIfPresent(base)
		case strings.HasPrefix(lt, "lib"):
			isSharedLib = true
		}
	}

	if len(sim.AffectedServices) > 0 && (isSharedLib || isDaemonPkg) {
		sim.RequiresRestart = true
	}
	if isOpenSSH {
		sim.RequiresRestart = true
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			"Upgrading OpenSSH reloads the SSH daemon; keep your current SSH session open while verifying new logins.")
	}
	if isOpenSSL {
		sim.RequiresRestart = true
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			"Running TLS daemons keep the previous libssl in memory until restarted (vigil runs apt with NEEDRESTART_MODE=l so active connections stay up).")
	}
	if isGlibc {
		sim.RequiresRestart = true
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			"Core glibc upgrade affects multiple processes; running services may need restart or maintenance reboot to clear old library mappings.")
	}
	if !isOpenSSL && !isGlibc && isSharedLib && len(sim.AffectedServices) > 0 {
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			fmt.Sprintf("Shared library update affects running service(s): %s (reload/restart may be required for active processes).", strings.Join(sim.AffectedServices, ", ")))
	} else if !isOpenSSH && isDaemonPkg && len(sim.AffectedServices) > 0 {
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			fmt.Sprintf("Package post-install script may briefly reload service(s): %s.", strings.Join(sim.AffectedServices, ", ")))
	}
	if sim.MajorVersionJump {
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			"Major version change detected between installed and candidate versions; check configuration compatibility.")
	}
	if sim.CacheMayBeStale {
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			"Local package cache shows no newer candidate yet despite upstream advisory; Apply runs apt-get update first and refuses to downgrade or remove packages.")
	}
	if len(sim.NewlyInstalled) > 0 {
		sim.BreakingRisks = appendUniqueStr(sim.BreakingRisks,
			fmt.Sprintf("Upgrade will also install new dependencies: %s.", strings.Join(sim.NewlyInstalled, ", ")))
	}
}

func firstPkgStem(lt string) string {
	for _, known := range []string{"nginx", "caddy", "haproxy", "postgresql", "redis", "mariadb", "mysql", "docker", "containerd"} {
		if strings.HasPrefix(lt, known) {
			return known
		}
	}
	return lt
}

func appendUniqueStr(dst []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return dst
	}
	for _, existing := range dst {
		if existing == val {
			return dst
		}
	}
	return append(dst, val)
}
