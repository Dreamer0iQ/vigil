//go:build !linux

package main

import (
	"context"
	"errors"
)

func runAgentDaemon(_ context.Context, _ agentOptions) error {
	return errors.New("vigil-agent runs on Linux hosts only; use vigil-cli to manage remote hubs over SSH")
}
