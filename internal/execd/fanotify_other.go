//go:build !linux

package execd

import "context"

func (r *FanotifyRelay) runPlatform(ctx context.Context) error {
	r.setState(false, false, "unsupported", "fanotify requires Linux")
	<-ctx.Done()
	return ctx.Err()
}
