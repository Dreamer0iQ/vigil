//go:build linux

package main

import (
	"context"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"

	"vigil/internal/app"
)

const defaultHubGoMemLimitBytes int64 = 384 << 20

func runHubDaemon(ctx context.Context, opts hubOptions) error {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(defaultHubGoMemLimitBytes)
	}

	cfgPath := app.ResolveConfigPath(opts.ConfigPath)
	app.SetBuildVersion(Version)

	cfg, exists, err := loadHubConfig(cfgPath)
	if err != nil {
		return err
	}
	if !exists {
		slog.Warn("config file not found; starting vigil-hub with defaults", "config", cfgPath)
	}
	if err := applyHubRole(cfg, opts.AllowSolo); err != nil {
		return err
	}

	runOpts := buildHubRunOptions(opts, cfg)
	slog.Info("starting vigil-hub control plane",
		"role", cfg.Role,
		"uid", os.Geteuid(),
		"unprivileged", os.Geteuid() != 0,
		"config", cfgPath,
		"data_dir", cfg.DataDir,
		"execd_delegation", runOpts.ExecdSocket != "",
		"version", Version,
	)

	return app.RunWithOptions(ctx, cfg, cfgPath, runOpts)
}
