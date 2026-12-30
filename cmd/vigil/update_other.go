//go:build !linux

package main

import (
	"context"
	"io"

	"vigil/internal/cli"
)

type platformUpdateInfo struct{}

func preparePlatformUpdate(string) platformUpdateInfo {
	return platformUpdateInfo{}
}

func finalizePlatformUpdate(
	ctx context.Context,
	stdout, stderr io.Writer,
	_ platformUpdateInfo,
	targetPath, backupPath, binSHA256 string,
	opts cli.UpdateFlags,
) error {
	return cli.DefaultFinalizeUpdate(ctx, stdout, stderr, nil, targetPath, backupPath, binSHA256, opts)
}
