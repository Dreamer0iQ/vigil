//go:build !linux

package execd

import "net"

// getPeerCred fails closed on non-Linux platforms where Linux SO_PEERCRED is unavailable.
func getPeerCred(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, ErrPeerCredUnsupported
}
