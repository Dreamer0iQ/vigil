//go:build !linux

package collector

import (
	"context"
	"syscall"
	"time"
)

func waitFDReadable(_ int, _ time.Duration) (bool, error) {
	return false, syscall.ENOSYS
}

func (c *IntrusionCollector) runInotifyWatcher(ctx context.Context, existing []string, metadataOnly bool, ready ...chan struct{}) error {
	signalReady := makeReadySignaler(ready)
	defer signalReady()
	return c.runInotifyWatcherInternal(ctx, existing, metadataOnly, nil, signalReady)
}

func (c *IntrusionCollector) runInotifyWatcherInternal(
	_ context.Context,
	_ []string,
	_ bool,
	_ func(path string),
	onReady func(),
) error {
	if onReady != nil {
		onReady()
	}
	return nil
}
