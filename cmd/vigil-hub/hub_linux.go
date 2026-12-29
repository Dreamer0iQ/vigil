//go:build linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"

	"vigil/internal/app"
	"vigil/internal/core"
)

const defaultHubGoMemLimitBytes int64 = 384 << 20

func runHubDaemon(ctx context.Context, opts hubOptions) error {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(defaultHubGoMemLimitBytes)
	}

	cfgPath := app.ResolveConfigPath(opts.ConfigPath)
	app.SetBuildVersion(Version)

	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if !exists {
		slog.Warn("config file not found; starting vigil-hub with defaults", "config", cfgPath)
	}

	switch cfg.Role {
	case core.RoleNode:
		return errors.New("config specifies role=node; run vigil-agent on monitored nodes instead of vigil-hub")
	case core.RoleSolo:
		if !opts.AllowSolo {
			slog.Info("overriding role=solo to role=hub for dedicated vigil-hub control-plane binary")
			cfg.Role = core.RoleHub
		}
	case "", core.RoleHub:
		cfg.Role = core.RoleHub
	}

	slog.Info("starting vigil-hub control plane",
		"role", cfg.Role,
		"uid", os.Geteuid(),
		"unprivileged", os.Geteuid() != 0,
		"config", cfgPath,
		"version", Version,
	)

	return app.Run(ctx, cfg, cfgPath)
}
