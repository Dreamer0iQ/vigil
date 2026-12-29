//go:build !unix

package execd

import (
	"fmt"
	"net"
	"os"
)

func listenUnixWithMode(socketPath string, _ os.FileMode, _ int) (*net.UnixListener, error) {
	return nil, fmt.Errorf("unix domain socket daemon unsupported on this platform (%s)", socketPath)
}
