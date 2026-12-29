//go:build !linux

package main

import (
	"context"
	"errors"
)

func runExecd(_ context.Context, _ execdOptions) error {
	return errors.New("vigil-execd runs on Linux hosts only")
}
