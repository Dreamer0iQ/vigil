package actions

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	reValidLinuxUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

	allowedPkgCacheSubdirs = map[string]struct{}{
		"pip":         {},
		"uv":          {},
		"npm":         {},
		"yarn":        {},
		"pnpm":        {},
		"go-build":    {},
		"huggingface": {},
		"torch":       {},
		"node-gyp":    {},
	}
)

// CacheCleanResult describes the result of a clean_cache operation.
type CacheCleanResult struct {
	FreedBytes uint64 `json:"freed_bytes"`
	Output     string `json:"output"`
}

// CacheCleanExecutor abstracts filesystem/journal/docker cache cleanup so
// CacheCleanAction is 100% unit-testable without host mutations.
type CacheCleanExecutor interface {
	EstimateBytes(ctx context.Context, op, target string) (uint64, error)
	FreeBytes(ctx context.Context, target string) (uint64, error)
	Clean(ctx context.Context, op, target string, keepMB, minAgeDays int) (CacheCleanResult, error)
}

// CacheCleanAction implements the unified Action lifecycle for clean_cache.
// Cache cleanup is strictly allowlisted and irreversible.
type CacheCleanAction struct {
	exec        CacheCleanExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*CacheCleanAction)(nil)

// NewCacheCleanAction constructs a CacheCleanAction with pluggable executor and policy hooks.
func NewCacheCleanAction(exec CacheCleanExecutor, policyCheck PolicyCheckFunc) *CacheCleanAction {
	return &CacheCleanAction{exec: exec, policyCheck: policyCheck}
}

func (a *CacheCleanAction) Name() string     { return "clean_cache" }
func (a *CacheCleanAction) Reversible() bool { return false }

type cacheCleanArgs struct {
	Op         string
	Target     string
	KeepMB     int
	MinAgeDays int
}

func isAllowedPkgCacheTarget(target string) bool {
	if target == "" || strings.Contains(target, "..") || strings.ContainsAny(target, "\x00\r\n") {
		return false
	}
	clean := filepath.Clean(target)
	if !filepath.IsAbs(clean) || clean != target {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	switch {
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".cache":
		_, ok := allowedPkgCacheSubdirs[parts[2]]
		return ok
	case len(parts) == 4 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == ".cache":
		_, ok := allowedPkgCacheSubdirs[parts[3]]
		return ok
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".npm" && parts[2] == "_cacache":
		return true
	case len(parts) == 4 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == ".npm" && parts[3] == "_cacache":
		return true
	case len(parts) == 5 && parts[0] == "root" && parts[1] == "go" && parts[2] == "pkg" && parts[3] == "mod" && parts[4] == "cache":
		return true
	case len(parts) == 6 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == "go" && parts[3] == "pkg" && parts[4] == "mod" && parts[5] == "cache":
		return true
	default:
		return false
	}
}

func parseCacheCleanArgs(params Params) (cacheCleanArgs, error) {
	op := strings.ToLower(params.String("op"))
	target := params.String("target")
	keepMB, _ := params.Int("keep_mb")
	minAgeDays, _ := params.Int("min_age_days")

	switch op {
	case "journal_vacuum":
		if target == "" {
			target = "/var/log/journal"
		}
		if target != "/var/log/journal" {
			return cacheCleanArgs{}, fmt.Errorf("%w: invalid journal_vacuum target %q", ErrInvalidParams, target)
		}
	case "apt_clean":
		if target == "" {
			target = "/var/cache/apt/archives"
		}
		if target != "/var/cache/apt/archives" {
			return cacheCleanArgs{}, fmt.Errorf("%w: invalid apt_clean target %q", ErrInvalidParams, target)
		}
	case "docker_builder_prune":
		if target == "" {
			target = "docker:build_cache"
		}
		if target != "docker:build_cache" {
			return cacheCleanArgs{}, fmt.Errorf("%w: invalid docker_builder_prune target %q", ErrInvalidParams, target)
		}
	case "docker_image_prune":
		if target == "" {
			target = "docker:unused_images"
		}
		if target != "docker:unused_images" {
			return cacheCleanArgs{}, fmt.Errorf("%w: invalid docker_image_prune target %q", ErrInvalidParams, target)
		}
	case "tmp_stale_clean":
		if target == "" {
			target = "/tmp"
		}
		clean := filepath.Clean(target)
		if clean != "/tmp" && clean != "/var/tmp" {
			return cacheCleanArgs{}, fmt.Errorf("%w: tmp_stale_clean target must be /tmp or /var/tmp, got %q", ErrInvalidParams, target)
		}
		target = clean
	case "pkg_cache_clean":
		if !isAllowedPkgCacheTarget(target) {
			return cacheCleanArgs{}, fmt.Errorf("%w: pkg_cache_clean target %q is not an allowlisted cache path", ErrInvalidParams, target)
		}
		target = filepath.Clean(target)
	default:
		return cacheCleanArgs{}, fmt.Errorf("%w: unsupported clean_cache op %q", ErrInvalidParams, op)
	}

	return cacheCleanArgs{
		Op:         op,
		Target:     target,
		KeepMB:     keepMB,
		MinAgeDays: minAgeDays,
	}, nil
}

func (a *CacheCleanAction) Validate(params Params) error {
	args, err := parseCacheCleanArgs(params)
	if err != nil {
		return err
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["op"] = args.Op
		checkParams["target"] = args.Target
		if err := a.policyCheck(a.Name(), args.Target, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *CacheCleanAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	args, _ := parseCacheCleanArgs(params)

	var est uint64
	if a.exec != nil {
		if b, err := a.exec.EstimateBytes(ctx, args.Op, args.Target); err == nil {
			est = b
		}
	}
	return Plan{
		Summary:       fmt.Sprintf("clean_cache %s on %s (estimated reclaim: %d bytes)", args.Op, args.Target, est),
		Reversible:    false,
		BreakingRisks: []string{"Deleted cache artifacts cannot be restored via 24h Undo (they will be rebuilt on demand)."},
		Details: map[string]any{
			"op":              args.Op,
			"target":          args.Target,
			"keep_mb":         args.KeepMB,
			"min_age_days":    args.MinAgeDays,
			"estimated_bytes": est,
		},
	}, nil
}

func (a *CacheCleanAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: cache clean executor", ErrExecutorUnavailable)
	}
	args, _ := parseCacheCleanArgs(params)

	beforeFree, _ := a.exec.FreeBytes(ctx, args.Target)
	res, err := a.exec.Clean(ctx, args.Op, args.Target, args.KeepMB, args.MinAgeDays)
	if err != nil {
		return Snapshot{}, fmt.Errorf("clean_cache %s failed: %w", args.Op, err)
	}
	afterFree, _ := a.exec.FreeBytes(ctx, args.Target)

	freed := res.FreedBytes
	if freed == 0 && afterFree > beforeFree {
		freed = afterFree - beforeFree
	}
	data := map[string]any{
		"op":                args.Op,
		"target":            args.Target,
		"before_free_bytes": beforeFree,
		"after_free_bytes":  afterFree,
		"freed_bytes":       freed,
		"reversible":        false,
		"non_reversible":    true,
		"output":            strings.TrimSpace(res.Output),
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     args.Target,
		Reversible: false,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *CacheCleanAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: cache clean executor", ErrExecutorUnavailable)
	}
	args, _ := parseCacheCleanArgs(params)
	free, err := a.exec.FreeBytes(ctx, args.Target)
	if err != nil {
		return fmt.Errorf("%w: inspect free space for %s: %v", ErrVerificationFailed, args.Target, err)
	}
	if minFree, ok := params.Int("min_free_bytes"); ok && minFree > 0 && free < uint64(minFree) {
		return fmt.Errorf("%w: free bytes %d below required minimum %d", ErrVerificationFailed, free, minFree)
	}
	return nil
}

func (a *CacheCleanAction) Undo(_ context.Context, _ Snapshot) error {
	return fmt.Errorf("%w: clean_cache cannot be undone", ErrNotReversible)
}
