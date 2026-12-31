//go:build linux

package actions

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func statDevUint64(st *syscall.Stat_t) uint64 {
	if st == nil {
		return 0
	}
	return uint64(st.Dev)
}

func statMaxTime(st *syscall.Stat_t) time.Time {
	m := time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
	a := time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec))
	c := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	maxT := m
	if a.After(maxT) {
		maxT = a
	}
	if c.After(maxT) {
		maxT = c
	}
	return maxT
}

func openatNoFollowReadOnly(dirfd int, name string) (int, error) {
	return syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

func openatNoFollowDir(dirfd int, name string) (int, error) {
	return syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

const (
	atRemoveDir = 0x200
)

func unlinkatWithFlags(dirfd int, name string, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_UNLINKAT,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
		uintptr(flags),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// openNoFollowDirFD walks every directory component from baseFS using
// syscall.Openat(dirfd, seg, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, 0),
// eliminating intermediate and leaf symlink-swap TOCTOU races even when a symlink
// points inside the same root directory.
func openNoFollowDirFD(baseFS string, segments []string) (int, error) {
	if baseFS == "" {
		baseFS = "/"
	}
	curFD, err := syscall.Open(baseFS, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, '/') || strings.ContainsRune(seg, 0) {
			_ = syscall.Close(curFD)
			return -1, fmt.Errorf("invalid path segment %q", seg)
		}
		nextFD, oErr := syscall.Openat(curFD, seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = syscall.Close(curFD)
		if oErr != nil {
			return -1, fmt.Errorf("refusing symlink or inaccessible directory component %q: %w", seg, oErr)
		}
		curFD = nextFD
	}
	return curFD, nil
}

// readdirnamesAtFD returns all entry names in the directory pinned by dirfd
// without closing dirfd and without following any pathname.
func readdirnamesAtFD(dirfd int) ([]string, error) {
	cloneFD, err := syscall.Openat(dirfd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(cloneFD), ".")
	if f == nil {
		_ = syscall.Close(cloneFD)
		return nil, fmt.Errorf("failed to wrap directory fd")
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// removeDirContentsAtFD recursively unlinks entries inside the directory pinned by dirfd
// using O_NOFOLLOW + fstatat + unlinkat, never following symlinks and never crossing
// filesystem boundaries (st.Dev != rootDev). Returns the count of top-level entries removed.
func removeDirContentsAtFD(dirfd int, rootDev uint64, depth int) (int, error) {
	if depth > maxFDWalkDepth {
		return 0, fmt.Errorf("directory nesting exceeds maximum depth %d", maxFDWalkDepth)
	}
	names, err := readdirnamesAtFD(dirfd)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, name := range names {
		if name == "." || name == ".." || name == "" {
			continue
		}
		var st syscall.Stat_t
		if err := fstatatNoFollow(dirfd, name, &st); err != nil {
			continue
		}
		ftype := st.Mode & syscall.S_IFMT
		if ftype == syscall.S_IFDIR {
			if st.Dev != rootDev {
				continue
			}
			subFD, err := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				continue
			}
			var subSt syscall.Stat_t
			if fErr := syscall.Fstat(subFD, &subSt); fErr != nil || subSt.Dev != rootDev {
				_ = syscall.Close(subFD)
				continue
			}
			_, _ = removeDirContentsAtFD(subFD, rootDev, depth+1)
			_ = syscall.Close(subFD)
			if err := unlinkatWithFlags(dirfd, name, atRemoveDir); err == nil && depth == 0 {
				removed++
			}
			continue
		}
		// Non-directory entry (regular file, symlink itself — NOT target, FIFO, etc.):
		// unlink the entry itself pinned to dirfd.
		if err := unlinkatWithFlags(dirfd, name, 0); err == nil && depth == 0 {
			removed++
		}
	}
	return removed, nil
}
