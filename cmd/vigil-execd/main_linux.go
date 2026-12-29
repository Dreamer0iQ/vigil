//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/execd"
	"vigil/internal/policy"
)

const defaultExecdGoMemLimitBytes int64 = 64 << 20

func runExecd(ctx context.Context, opts execdOptions) error {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(defaultExecdGoMemLimitBytes)
	}

	cfg, err := loadConfigOrDefault(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", opts.ConfigPath, err)
	}

	allowedUIDs, err := resolveAllowedUIDs(opts)
	if err != nil {
		return err
	}
	if len(allowedUIDs) == 0 && !opts.AllowRoot {
		return errors.New("refusing to start without any allowed peer UID (set --allow-uid, --allow-user, or --allow-root)")
	}

	socketGID, err := resolveSocketGID(opts.SocketGroup)
	if err != nil {
		return err
	}

	guard := policy.NewGuard(cfg)
	seedProtectedInfraLiterals(guard, cfg)
	redactor := policy.NewRedactor()
	journal := policy.NewJournal(cfg.DataDir, nil, cfg.Security.DeadmanMinutes)
	journal.SetLocalNodeID(cfg.NodeName)
	if strings.TrimSpace(opts.ConfigPath) != "" {
		journal.SetConfigPath(opts.ConfigPath)
	}
	defer journal.Close()

	// Recover any expired Dead-Man's Switch actions before serving new RPCs.
	if reverted, rErr := journal.RevertExpiredDeadman(ctx); rErr != nil {
		slog.Warn("execd startup deadman sweep failed", "err", rErr)
	} else if reverted > 0 {
		slog.Warn("execd auto-reverted expired Dead-Man's Switch action(s)", "count", reverted)
	}

	registry := execd.NewPrivilegedRegistry(execd.PrivilegedDeps{
		NodeID:   cfg.NodeName,
		DataDir:  cfg.DataDir,
		Guard:    guard,
		Journal:  journal,
		Redactor: redactor,
	})

	var fanRelay *execd.FanotifyRelay
	if opts.Fanotify {
		watchPaths := buildFanotifyWatchPaths(cfg, opts.ConfigPath)
		fanRelay = execd.NewFanotifyRelay(watchPaths)
	}

	srv, err := execd.NewServer(execd.ServerConfig{
		SocketPath:  opts.SocketPath,
		SocketMode:  0o660,
		SocketGID:   socketGID,
		AllowedUIDs: allowedUIDs,
		AllowRoot:   opts.AllowRoot,
		Guard:       guard,
		Registry:    registry,
		Redactor:    redactor,
		Fanotify:    fanRelay,
		Version:     Version,
		Logger:      slog.Default(),
	})
	if err != nil {
		return err
	}
	if err := srv.Listen(); err != nil {
		return err
	}

	slog.Info("vigil-execd listening",
		"socket", opts.SocketPath,
		"allowed_uids", allowedUIDs,
		"allow_root", opts.AllowRoot,
		"socket_gid", socketGID,
		"fanotify", opts.Fanotify,
		"version", Version,
	)

	var wg sync.WaitGroup
	if fanRelay != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fanRelay.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("execd fanotify watcher exited", "err", err)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				if n, rErr := journal.RevertExpiredDeadman(sCtx); rErr != nil && !errors.Is(rErr, context.Canceled) {
					slog.Warn("execd deadman sweep failed", "err", rErr)
				} else if n > 0 {
					slog.Warn("execd auto-reverted expired Dead-Man's Switch action(s)", "count", n)
				}
				cancel()
			}
		}
	}()

	serveErr := srv.Serve(ctx)
	wg.Wait()
	return serveErr
}

func loadConfigOrDefault(cfgPath string) (*config.Config, error) {
	cfg, err := config.Load(cfgPath)
	if err == nil {
		if strings.TrimSpace(cfg.DataDir) == "" {
			cfg.DataDir = "/var/lib/vigil"
		}
		if strings.TrimSpace(cfg.NodeName) == "" {
			if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
				cfg.NodeName = hn
			} else {
				cfg.NodeName = "local"
			}
		}
		return cfg, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.DefaultConfig()
		cfg.DataDir = "/var/lib/vigil"
		cfg.ApplyEnvOverrides()
		if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
			cfg.NodeName = hn
		}
		return cfg, nil
	}
	return nil, err
}

func resolveAllowedUIDs(opts execdOptions) ([]uint32, error) {
	if opts.AllowUID >= 0 {
		if opts.AllowUID > math.MaxUint32 {
			return nil, fmt.Errorf("invalid --allow-uid %d", opts.AllowUID)
		}
		return []uint32{uint32(opts.AllowUID)}, nil
	}
	userName := strings.TrimSpace(opts.AllowUser)
	if userName == "" {
		return nil, nil
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return nil, fmt.Errorf("lookup --allow-user %q: %w (create system user or pass --allow-uid)", userName, err)
	}
	parsed, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse uid for user %q (%q): %w", userName, u.Uid, err)
	}
	return []uint32{uint32(parsed)}, nil
}

func resolveSocketGID(groupName string) (int, error) {
	name := strings.TrimSpace(groupName)
	if name == "" {
		return -1, nil
	}
	if gid, err := strconv.Atoi(name); err == nil && gid >= 0 {
		return gid, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1, fmt.Errorf("lookup --socket-group %q: %w", name, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil || gid < 0 {
		return -1, fmt.Errorf("parse gid for group %q (%q): %w", name, g.Gid, err)
	}
	return gid, nil
}

func buildFanotifyWatchPaths(cfg *config.Config, cfgPath string) []string {
	paths := []string{
		"/etc/vigil",
		filepath.Join(cfg.DataDir, "keys"),
		filepath.Join(cfg.DataDir, "tls"),
		filepath.Join(cfg.DataDir, "ephemeral_web_token"),
	}
	if strings.TrimSpace(cfgPath) != "" {
		paths = append(paths, filepath.Dir(filepath.Clean(cfgPath)))
	}
	paths = append(paths, cfg.Security.CanaryPaths...)
	return paths
}
