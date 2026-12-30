//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/core"
	"vigil/internal/updater"
)

type platformUpdateInfo struct {
	role   core.Role
	nodeID string
}

func preparePlatformUpdate(cfgPath string) platformUpdateInfo {
	var info platformUpdateInfo

	// Stat-only check first so node/hub detection never opens /etc/vigil/config.yaml unnecessarily.
	if _, err := os.Stat("/var/lib/vigil/keys/node.key"); err == nil {
		info.role = core.RoleNode
	} else if _, err := os.Stat("/var/lib/vigil/hub_tls_fp"); err == nil {
		info.role = core.RoleNode
	}
	if info.role == core.RoleNode {
		if host, hErr := os.Hostname(); hErr == nil && strings.TrimSpace(host) != "" {
			info.nodeID = strings.TrimSpace(host)
		}
	}

	resolved := resolveConfigPath(cfgPath)
	if resolved == "" {
		return info
	}
	if _, err := os.Stat(resolved); err != nil {
		return info
	}
	// If already identified as non-node via stat or default node check, avoid opening config.yaml
	// unless node_id is still empty or a custom --config was passed.
	if info.role != core.RoleNode {
		if _, err := os.Stat("/var/lib/vigil/keys/hub.key"); err == nil && filepath.Clean(resolved) == app.SystemConfigPath {
			info.role = core.RoleHub
			return info
		}
	}
	if cfg, exists, err := app.LoadConfigOrDefault(resolved); err == nil && exists && cfg != nil {
		// Hold briefly while the running daemon's fanotify worker inspects /proc/<pid>/exe
		// BEFORE ReplaceExecutable renames over the binary path and turns exe into (deleted).
		selfConfigReadExitGrace()
		info.role = cfg.Role
		if strings.TrimSpace(cfg.NodeName) != "" {
			info.nodeID = strings.TrimSpace(cfg.NodeName)
		}
	}
	return info
}

func isSystemdServiceActive(ctx context.Context, unit string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return exec.CommandContext(cCtx, "systemctl", "is-active", "--quiet", unit).Run() == nil
}

func restartSystemdService(ctx context.Context, unit string) error {
	cCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cCtx, "systemctl", "restart", unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func finalizePlatformUpdate(
	ctx context.Context,
	stdout, stderr io.Writer,
	info platformUpdateInfo,
	targetPath, backupPath, binSHA256 string,
	opts cli.UpdateFlags,
) error {
	st := cli.NewStyler(stdout)
	stErr := cli.NewStyler(stderr)

	defer func() {
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
	}()

	var repinCmd string
	if info.role == core.RoleNode {
		nodeID := strings.TrimSpace(info.nodeID)
		if nodeID == "" {
			nodeID = "<node-id>"
		}
		if binSHA256 != "" {
			repinCmd = fmt.Sprintf("vigil nodes re-pin %s --sha256 %s", nodeID, binSHA256)
		} else {
			repinCmd = fmt.Sprintf("vigil nodes re-pin %s", nodeID)
		}
		st.Info(stdout, "remote node upgrade detected")
		if binSHA256 != "" {
			fmt.Fprintf(stdout, "  new binary sha256: %s\n", binSHA256)
		}
		fmt.Fprintln(stdout, "  run on the hub BEFORE restarting vigil.service:")
		fmt.Fprintf(stdout, "    %s\n", repinCmd)
	}

	if opts.NoRestart {
		st.Info(stdout, "skipping vigil.service restart (--no-restart)")
		if repinCmd != "" {
			fmt.Fprintln(stdout, "  after re-pinning on the hub, run: sudo systemctl restart vigil")
		}
		return nil
	}

	if !isSystemdServiceActive(ctx, "vigil") {
		return nil
	}

	doRestart := true
	if info.role == core.RoleNode {
		switch {
		case opts.AutoRestart:
			st.Info(stdout, "auto-restarting remote node (--auto-restart)")
		case opts.Yes:
			doRestart = false
			stErr.Warn(stderr, "non-interactive (-y) on node role: skipping vigil.service restart until re-pinned on the hub")
			fmt.Fprintf(stderr, "  1) Run on the hub:    %s\n", repinCmd)
			fmt.Fprintln(stderr, "  2) Run on this node:  sudo systemctl restart vigil")
		case cli.IsStdinTerminal():
			doRestart = cli.PromptYesNo(fmt.Sprintf("  Have you run %q on the hub? Restart vigil now? [Y/n]: ", repinCmd), true)
		default:
			doRestart = false
			stErr.Warn(stderr, "non-interactive node upgrade: skipping restart until re-pinned on the hub")
			fmt.Fprintf(stderr, "  1) Run on the hub:    %s\n", repinCmd)
			fmt.Fprintln(stderr, "  2) Run on this node:  sudo systemctl restart vigil")
		}
	}

	if !doRestart {
		st.Info(stdout, "skipped vigil.service restart; run 'sudo systemctl restart vigil' after re-pinning on the hub")
		return nil
	}

	st.Info(stdout, "restarting vigil systemd service to verify upgrade")
	if err := restartSystemdService(ctx, "vigil"); err != nil {
		stErr.Fail(stderr, "systemctl restart vigil failed after upgrade; rolling back")
		if rbErr := updater.RollbackExecutable(targetPath, backupPath); rbErr == nil {
			backupPath = ""
			_ = restartSystemdService(ctx, "vigil")
		}
		return err
	}
	time.Sleep(1 * time.Second)
	if !isSystemdServiceActive(ctx, "vigil") {
		stErr.Fail(stderr, "vigil service did not stay active after upgrade; rolling back")
		if rbErr := updater.RollbackExecutable(targetPath, backupPath); rbErr == nil {
			backupPath = ""
			_ = restartSystemdService(ctx, "vigil")
		}
		return fmt.Errorf("vigil service failed to stay active after upgrade (rolled back)")
	}
	st.OK(stdout, "vigil service restarted cleanly")
	return nil
}
