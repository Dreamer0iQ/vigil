//go:build linux

package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/core"
)

const (
	defaultNodeGoMemLimitBytes int64 = 128 << 20
	defaultHubGoMemLimitBytes  int64 = 384 << 20
)

func goMemLimitBytesForRole(role core.Role) int64 {
	if role == core.RoleNode {
		return defaultNodeGoMemLimitBytes
	}
	return defaultHubGoMemLimitBytes
}

// applyRoleMemoryLimit sets Go's soft memory limit according to role when
// GOMEMLIMIT is not explicitly set in the environment, preventing cgroup OOM kills
// under MemoryMax on constrained VPS hosts.
func applyRoleMemoryLimit(role core.Role) (limit int64, applied bool) {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return 0, false
	}
	limit = goMemLimitBytesForRole(role)
	debug.SetMemoryLimit(limit)
	return limit, true
}

func resolveConfigPath(explicit string) string {
	return app.ResolveConfigPath(explicit)
}

func hasLocalConfig(cfgPath string) bool {
	p := strings.TrimSpace(cfgPath)
	if p == "" {
		return false
	}
	// #nosec G703 -- read-only existence check for operator-supplied local CLI config path
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

func dispatchLocalStart(cfgPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	app.SetBuildVersion(Version)
	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if !exists {
		st := cli.NewStyler(os.Stdout)
		st.Warn(os.Stdout, "no config at %s; running with defaults (run 'vigil setup' to persist)", cfgPath)
	}
	applyRoleMemoryLimit(cfg.Role)
	return app.Run(ctx, cfg, cfgPath)
}

func dispatchLocalSetup(cfgPath string, args []string) error {
	return runSetup(cfgPath, args)
}

func dispatchLocalMigrate(cfgPath string, args []string) error {
	return runMigrate(cfgPath, args)
}

func dispatchLocalStatus(cfgPath string, args []string) error {
	return runStatus(cfgPath, args)
}

func dispatchLocalScan(cfgPath string) error {
	return runScan(cfgPath)
}

func dispatchLocalHunt(cfgPath string) error {
	return runHunt(cfgPath)
}

func dispatchLocalVulns(cfgPath string) error {
	return runVulns(cfgPath)
}

func dispatchLocalDoctor(cfgPath string) error {
	return runDoctor(cfgPath)
}

func dispatchLocalWork(cfgPath string, args []string) error {
	return runWork(cfgPath, args)
}

func dispatchLocalAutonomy(cfgPath string, args []string) error {
	return runAutonomy(cfgPath, args)
}

func dispatchLocalAIMode(cfgPath string, args []string) error {
	return runAIMode(cfgPath, args)
}

func dispatchLocalUndo(cfgPath string, args []string) error {
	return runUndo(cfgPath, args)
}

func dispatchLocalNodes(cfgPath string, args []string) error {
	return runNodes(cfgPath, args)
}

func dispatchLocalToken(cfgPath string) error {
	return runToken(cfgPath)
}

func dispatchLocalHealthcheck(cfgPath string, args []string) error {
	return runHealthcheck(cfgPath, args)
}

func dispatchLocalChain(cfgPath string, args []string) error {
	return runChain(cfgPath, args)
}

func dispatchLocalArchiveChain(cfgPath string, args []string) error {
	return runArchiveChain(cfgPath, args)
}

func dispatchLocalDeadmanRevert(cfgPath string, args []string) error {
	return runDeadmanRevert(cfgPath, args)
}
