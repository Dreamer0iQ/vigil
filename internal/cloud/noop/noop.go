// Package noop implements a fail-closed placeholder cloud controller used
// when no cloud provider is configured or configuration fails validation.
package noop

import (
	"context"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/core"
)

var _ core.CloudController = (*Controller)(nil)

// Controller implements core.CloudController by rejecting every operation with
// ErrNotConfigured (or the explicit configuration error).
type Controller struct {
	provider string
	err      error
}

// New constructs a noop cloud controller reporting provider and returning err (or ErrNotConfigured).
func New(provider string, err error) *Controller {
	return &Controller{
		provider: provider,
		err:      err,
	}
}

func (n *Controller) failure() error {
	if n.err != nil {
		return n.err
	}
	return common.ErrNotConfigured
}

func (n *Controller) FirewallLock(context.Context, core.NodeInfo) error { return n.failure() }
func (n *Controller) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "", n.failure()
}
func (n *Controller) PowerOff(context.Context, core.NodeInfo) error { return n.failure() }
func (n *Controller) Suspend(context.Context, core.NodeInfo) error  { return n.failure() }
func (n *Controller) ProviderName() string                          { return n.provider }
