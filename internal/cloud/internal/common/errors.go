package common

import (
	"errors"
	"fmt"
)

var (
	// ErrNotConfigured is returned by the noop controller or when required provider credentials/endpoints are missing.
	ErrNotConfigured = errors.New("cloud controller not configured")

	// ErrUnsupported is returned when a cloud provider/guest type does not support a requested action.
	ErrUnsupported = fmt.Errorf("cloud action unsupported: %w", errors.ErrUnsupported)
)
