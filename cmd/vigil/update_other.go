//go:build !linux

package main

import (
	"context"
	"io"
	"os"
	"vigil/internal/updater"
)

type platformUpdateInfo struct{}

func preparePlatformUpdate(string) platformUpdateInfo {
	return platformUpdateInfo{}
}

func finalizePlatformUpdate(
	_ context.Context,
	_ io.Writer,
	_ io.Writer,
	_ platformUpdateInfo,
	targetPath, backupPath, _ string,
	_ updateFlags,
) error {
	if backupPath != "" {
		// On Windows the running backup .exe may stay locked until process exit; ignore error and prune next run.
		_ = os.Remove(backupPath)
	}
	updater.CleanStaleBackups(targetPath)
	return nil
}
