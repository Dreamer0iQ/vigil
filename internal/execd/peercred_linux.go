//go:build linux

package execd

import (
	"fmt"
	"net"
	"syscall"
)

// getPeerCred retrieves kernel-authenticated peer PID, UID, and GID from a
// Linux Unix domain socket via SO_PEERCRED (syscall.GetsockoptUcred).
func getPeerCred(conn *net.UnixConn) (PeerCred, error) {
	if conn == nil {
		return PeerCred{}, fmt.Errorf("%w: nil unix connection", ErrPeerDenied)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("syscall conn: %w", err)
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if ctrlErr := raw.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); ctrlErr != nil {
		return PeerCred{}, fmt.Errorf("raw control: %w", ctrlErr)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("getsockopt SO_PEERCRED: %w", sockErr)
	}
	if ucred == nil {
		return PeerCred{}, fmt.Errorf("%w: empty ucred", ErrPeerDenied)
	}
	return PeerCred{
		PID: ucred.Pid,
		UID: ucred.Uid,
		GID: ucred.Gid,
	}, nil
}
