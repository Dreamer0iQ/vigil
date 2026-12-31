//go:build darwin

package actions

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func statDevUint64(st *syscall.Stat_t) uint64 {
	if st == nil || st.Dev < 0 {
		return 0
	}
	return uint64(st.Dev)
}

func statMaxTime(st *syscall.Stat_t) time.Time {
	m := time.Unix(st.Mtimespec.Sec, st.Mtimespec.Nsec)
	a := time.Unix(st.Atimespec.Sec, st.Atimespec.Nsec)
	c := time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec)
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
	return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
}

func openatNoFollowDir(dirfd int, name string) (int, error) {
	return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

func unlinkatWithFlags(dirfd int, name string, flags int) error {
	return unix.Unlinkat(dirfd, name, flags)
}

func fstatatNoFollow(dirfd int, name string, st *syscall.Stat_t) error {
	var ust unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &ust, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	st.Dev = ust.Dev
	st.Mode = ust.Mode
	st.Nlink = ust.Nlink
	st.Ino = ust.Ino
	st.Uid = ust.Uid
	st.Gid = ust.Gid
	st.Size = ust.Size
	st.Blocks = ust.Blocks
	st.Atimespec = syscall.Timespec{Sec: ust.Atim.Sec, Nsec: ust.Atim.Nsec}
	st.Mtimespec = syscall.Timespec{Sec: ust.Mtim.Sec, Nsec: ust.Mtim.Nsec}
	st.Ctimespec = syscall.Timespec{Sec: ust.Ctim.Sec, Nsec: ust.Ctim.Nsec}
	return nil
}

func openNoFollowDirFD(baseFS string, segments []string) (int, error) {
	if baseFS == "" {
		baseFS = "/"
	}
	curFD, err := unix.Open(baseFS, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, '/') || strings.ContainsRune(seg, 0) {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("invalid path segment %q", seg)
		}
		nextFD, oErr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if oErr != nil {
			return -1, fmt.Errorf("refusing symlink or inaccessible directory component %q: %w", seg, oErr)
		}
		curFD = nextFD
	}
	return curFD, nil
}

func readdirnamesAtFD(dirfd int) ([]string, error) {
	cloneFD, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(cloneFD), ".")
	if f == nil {
		_ = unix.Close(cloneFD)
		return nil, fmt.Errorf("failed to wrap directory fd")
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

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
			if statDevUint64(&st) != rootDev {
				continue
			}
			subFD, err := openatNoFollowDir(dirfd, name)
			if err != nil {
				continue
			}
			var subSt syscall.Stat_t
			if fErr := syscall.Fstat(subFD, &subSt); fErr != nil || statDevUint64(&subSt) != rootDev {
				_ = unix.Close(subFD)
				continue
			}
			_, _ = removeDirContentsAtFD(subFD, rootDev, depth+1)
			_ = unix.Close(subFD)
			if err := unlinkatWithFlags(dirfd, name, unix.AT_REMOVEDIR); err == nil && depth == 0 {
				removed++
			}
			continue
		}
		if err := unlinkatWithFlags(dirfd, name, 0); err == nil && depth == 0 {
			removed++
		}
	}
	return removed, nil
}
