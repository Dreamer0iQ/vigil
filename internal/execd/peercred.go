package execd

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// PeerCred holds kernel-verified Unix domain socket peer process credentials.
type PeerCred struct {
	PID int32
	UID uint32
	GID uint32
}

// PeerCredFunc extracts OS-verified credentials from an accepted UnixConn.
type PeerCredFunc func(conn *net.UnixConn) (PeerCred, error)

// verifyUnixSocketPath validates socketPath before bind, rejecting symlinks or
// non-socket regular files so a privileged daemon never unlinks arbitrary files.
func prepareSocketPath(socketPath string) error {
	clean := filepath.Clean(strings.TrimSpace(socketPath))
	if clean == "" || clean == "." || clean == string(filepath.Separator) {
		return fmt.Errorf("invalid socket path %q", socketPath)
	}
	dir := filepath.Dir(clean)
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: parent directory %s is a symlink", ErrSocketSymlink, dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("socket parent %s is not a directory", dir)
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(dir, 0o750); mkErr != nil {
			return fmt.Errorf("create socket directory %s: %w", dir, mkErr)
		}
	} else {
		return fmt.Errorf("stat socket parent %s: %w", dir, err)
	}

	fi, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("lstat socket path %s: %w", clean, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSocketSymlink, clean)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket path %s (mode %s)", clean, fi.Mode())
	}
	if err := os.Remove(clean); err != nil {
		return fmt.Errorf("remove stale socket %s: %w", clean, err)
	}
	return nil
}
