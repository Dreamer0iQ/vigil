//go:build !linux

package main

import (
	"context"
	"errors"
)

func runHubDaemon(_ context.Context, _ hubOptions) error {
	return errors.New("vigil-hub runs on Linux hosts only; use vigil-cli on macOS/Windows to manage remote Linux hubs over SSH")
}
