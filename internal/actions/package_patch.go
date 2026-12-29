package actions

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var reValidPackageName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9+.-]{0,126}[a-z0-9])?$`)

// PackagePatchSim captures the simulated result of a package upgrade dry-run.
type PackagePatchSim struct {
	PackageManager   string   `json:"package_manager"`
	CurrentVersion   string   `json:"current_version,omitempty"`
	CandidateVersion string   `json:"candidate_version,omitempty"`
	UpgradedPackages []string `json:"upgraded_packages,omitempty"`
	RemovedPackages  []string `json:"removed_packages,omitempty"`
	AffectedServices []string `json:"affected_services,omitempty"`
	RequiresReboot   bool     `json:"requires_reboot,omitempty"`
}

// PackagePatchExecutor abstracts OS package manager dry-run, upgrade, and
// version inspection (apt-get, apk, dnf, yum).
type PackagePatchExecutor interface {
	Simulate(ctx context.Context, pkg string) (PackagePatchSim, error)
	Upgrade(ctx context.Context, pkg string) (string, error)
	InstalledVersion(ctx context.Context, pkg string) (string, error)
}

// PackagePatchAction implements the unified Action lifecycle for patch_package.
// Package upgrades are irreversible via 24h Undo.
type PackagePatchAction struct {
	exec          PackagePatchExecutor
	policyCheck   PolicyCheckFunc
	IsKernelPkgFn func(string) bool
}

var _ Action = (*PackagePatchAction)(nil)

// NewPackagePatchAction constructs a PackagePatchAction with pluggable executor and policy hooks.
func NewPackagePatchAction(exec PackagePatchExecutor, policyCheck PolicyCheckFunc) *PackagePatchAction {
	return &PackagePatchAction{exec: exec, policyCheck: policyCheck}
}

// SetKernelChecker configures the callback used to detect host kernel packages
// (e.g. policy.IsKernelPackageName).
func (a *PackagePatchAction) SetKernelChecker(fn func(string) bool) {
	a.IsKernelPkgFn = fn
}

// WithKernelChecker configures IsKernelPkgFn and returns a for chaining.
func (a *PackagePatchAction) WithKernelChecker(fn func(string) bool) *PackagePatchAction {
	a.IsKernelPkgFn = fn
	return a
}

func (a *PackagePatchAction) Name() string     { return "patch_package" }
func (a *PackagePatchAction) Reversible() bool { return false }

func parsePackageName(params Params) (string, error) {
	pkg := params.String("package")
	if pkg == "" {
		pkg = params.String("target")
	}
	if !reValidPackageName.MatchString(pkg) {
		return "", fmt.Errorf("%w: invalid package name %q", ErrInvalidParams, pkg)
	}
	lower := strings.ToLower(strings.TrimSpace(pkg))
	if lower == "linux" || lower == "kernel" {
		return "", fmt.Errorf("%w: kernel package %q requires manual maintenance upgrade & reboot", ErrInvalidParams, pkg)
	}
	return pkg, nil
}

func (a *PackagePatchAction) Validate(params Params) error {
	pkg, err := parsePackageName(params)
	if err != nil {
		return err
	}
	if a.IsKernelPkgFn != nil && a.IsKernelPkgFn(pkg) {
		return fmt.Errorf("%w: kernel package %q requires manual maintenance upgrade & reboot", ErrInvalidParams, pkg)
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["package"] = pkg
		if err := a.policyCheck(a.Name(), pkg, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *PackagePatchAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	pkg, _ := parsePackageName(params)

	var sim PackagePatchSim
	if a.exec != nil {
		var err error
		sim, err = a.exec.Simulate(ctx, pkg)
		if err != nil {
			return Plan{}, fmt.Errorf("simulate patch_package %s: %w", pkg, err)
		}
	}

	risks := []string{"Package upgrades cannot be automatically rolled back via 24h Undo."}
	if len(sim.RemovedPackages) > 0 {
		risks = append(risks, fmt.Sprintf("Upgrade would remove packages: %s", strings.Join(sim.RemovedPackages, ", ")))
	}
	if len(sim.AffectedServices) > 0 {
		risks = append(risks, fmt.Sprintf("Affected services may restart: %s", strings.Join(sim.AffectedServices, ", ")))
	}
	if sim.RequiresReboot {
		risks = append(risks, "Upgrade indicates a host reboot may be required.")
	}

	summary := fmt.Sprintf("upgrade package %s", pkg)
	if sim.CurrentVersion != "" && sim.CandidateVersion != "" {
		summary = fmt.Sprintf("upgrade package %s (%s -> %s)", pkg, sim.CurrentVersion, sim.CandidateVersion)
	}
	return Plan{
		Summary:       summary,
		Reversible:    false,
		BreakingRisks: risks,
		Details: map[string]any{
			"package":           pkg,
			"package_manager":   sim.PackageManager,
			"current_version":   sim.CurrentVersion,
			"candidate_version": sim.CandidateVersion,
			"upgraded_packages": sim.UpgradedPackages,
			"removed_packages":  sim.RemovedPackages,
			"affected_services": sim.AffectedServices,
			"requires_reboot":   sim.RequiresReboot,
		},
	}, nil
}

func (a *PackagePatchAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: package patch executor", ErrExecutorUnavailable)
	}
	pkg, _ := parsePackageName(params)

	beforeVer, _ := a.exec.InstalledVersion(ctx, pkg)
	out, err := a.exec.Upgrade(ctx, pkg)
	if err != nil {
		return Snapshot{}, fmt.Errorf("patch_package %s failed: %w", pkg, err)
	}
	afterVer, _ := a.exec.InstalledVersion(ctx, pkg)

	data := map[string]any{
		"package":        pkg,
		"before_version": beforeVer,
		"after_version":  afterVer,
		"reversible":     false,
		"non_reversible": true,
		"output":         strings.TrimSpace(out),
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     pkg,
		Reversible: false,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *PackagePatchAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: package patch executor", ErrExecutorUnavailable)
	}
	pkg, _ := parsePackageName(params)
	ver, err := a.exec.InstalledVersion(ctx, pkg)
	if err != nil {
		return fmt.Errorf("%w: verify installed version of %s: %v", ErrVerificationFailed, pkg, err)
	}
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return fmt.Errorf("%w: package %s not installed after upgrade", ErrVerificationFailed, pkg)
	}
	if want := params.String("target_version"); want != "" && ver != want {
		return fmt.Errorf("%w: package %s version is %q, want %q", ErrVerificationFailed, pkg, ver, want)
	}
	return nil
}

func (a *PackagePatchAction) Undo(_ context.Context, _ Snapshot) error {
	return fmt.Errorf("%w: patch_package cannot be undone automatically", ErrNotReversible)
}
