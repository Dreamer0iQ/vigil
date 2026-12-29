//go:build unix

package execd

import (
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
)

var umaskMu sync.Mutex

// listenUnixWithMode binds a Unix domain socket atomically under umask 0117
// so the socket inode is never created world-accessible, then enforces mode
// 0660 and optional group ownership (root:<socketGID> when running as root).
func listenUnixWithMode(socketPath string, mode os.FileMode, socketGID int) (*net.UnixListener, error) {
	if mode == 0 {
		mode = 0o660
	}
	if err := prepareSocketPath(socketPath); err != nil {
		return nil, err
	}

	umaskMu.Lock()
	oldMask := syscall.Umask(0o117)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	syscall.Umask(oldMask)
	umaskMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}

	// Ensure listener does not unlink socket outside our controlled shutdown.
	ln.SetUnlinkOnClose(false)

	if err := os.Chmod(socketPath, mode); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod socket %s to %#o: %w", socketPath, mode, err)
	}

	if socketGID >= 0 {
		needChown := true
		if fi, statErr := os.Lstat(socketPath); statErr == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Gid) == socketGID {
				needChown = false
			}
		}
		if needChown {
			uid := -1
			if os.Geteuid() == 0 {
				uid = 0
			}
			if err := os.Chown(socketPath, uid, socketGID); err != nil {
				_ = ln.Close()
				_ = os.Remove(socketPath)
				return nil, fmt.Errorf("chown socket %s to %d:%d: %w", socketPath, uid, socketGID, err)
			}
		}
	}

	return ln, nil
}
