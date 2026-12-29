//go:build linux

package execd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Linux fanotify constants (<linux/fanotify.h>).
const (
	fanAccess          = 0x00000001
	fanModify          = 0x00000002
	fanAttrib          = 0x00000004
	fanCloseWrite      = 0x00000008
	fanCloseNoWrite    = 0x00000010
	fanOpen            = 0x00000020
	fanQOverflow       = 0x00004000
	fanEventOnChild    = 0x08000000
	fanWriteOrMetaMask = fanModify | fanCloseWrite | fanAttrib
	fanCloexec         = 0x00000001
	fanNonblock        = 0x00000002
	fanClassNotif      = 0x00000000
	fanMarkAdd         = 0x00000001
	fanMarkDontFollow  = 0x00000004
	fanNoFD            = -1
	fanAtFDCWD         = -100
	fanMetadataVer     = 3
	fanEventMetaSize   = 24
	pollIN             = 0x0001
)

type fanotifyEventMetadata struct {
	EventLen    uint32
	Vers        uint8
	Reserved    uint8
	MetadataLen uint16
	Mask        uint64
	FD          int32
	PID         int32
}

type pollFD struct {
	FD      int32
	Events  int16
	Revents int16
}

func fanotifySyscalls() (initNR, markNR uintptr, ok bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 300, 301, true
	case "arm64":
		return 262, 263, true
	case "386":
		return 338, 339, true
	case "arm":
		return 367, 368, true
	default:
		return 0, 0, false
	}
}

func sysFanotifyInit(flags, eventFFlags uintptr) (int, error) {
	initNR, _, ok := fanotifySyscalls()
	if !ok {
		return -1, syscall.ENOSYS
	}
	fd, _, errno := syscall.Syscall(initNR, flags, eventFFlags, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func sysFanotifyMark(fd int, flags uint, mask uint64, dirfd int, path string) error {
	_, markNR, ok := fanotifySyscalls()
	if !ok {
		return syscall.ENOSYS
	}
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		_, _, errno := syscall.Syscall6(
			markNR,
			uintptr(fd),
			uintptr(flags),
			uintptr(mask),
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			0,
		)
		if errno != 0 {
			return errno
		}
		return nil
	}
	_, _, errno := syscall.Syscall6(
		markNR,
		uintptr(fd),
		uintptr(flags),
		uintptr(mask&0xffffffff),
		uintptr(mask>>32),
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func waitFDReadable(fd int, timeout time.Duration) (bool, error) {
	if fd < 0 || fd > math.MaxInt32 {
		return false, syscall.EBADF
	}
	pfd := pollFD{
		FD:     int32(fd),
		Events: pollIN,
	}
	ts := syscall.NsecToTimespec(timeout.Nanoseconds())
	n, _, errno := syscall.Syscall6(
		syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&pfd)),
		1,
		uintptr(unsafe.Pointer(&ts)),
		0,
		0,
		0,
	)
	if errno != 0 {
		if errno == syscall.EINTR {
			return false, nil
		}
		return false, errno
	}
	return int(n) > 0 && (pfd.Revents&pollIN) != 0, nil
}

func (r *FanotifyRelay) runPlatform(ctx context.Context) error {
	fd, err := sysFanotifyInit(
		uintptr(fanCloexec|fanNonblock|fanClassNotif),
		uintptr(syscall.O_RDONLY|syscall.O_LARGEFILE|syscall.O_CLOEXEC),
	)
	if err != nil {
		r.setState(false, false, "unavailable", err.Error())
		slog.Warn("execd fanotify unavailable; continuing without kernel watcher", "err", err)
		<-ctx.Done()
		return ctx.Err()
	}
	defer syscall.Close(fd)

	r.mu.RLock()
	paths := append([]string(nil), r.watchPaths...)
	r.mu.RUnlock()

	marked := make([]string, 0, len(paths))
	markMask := uint64(fanOpen | fanModify | fanCloseWrite | fanEventOnChild)
	for _, p := range paths {
		fi, statErr := os.Stat(p)
		if statErr != nil {
			continue
		}
		m := markMask
		if !fi.IsDir() {
			m = uint64(fanOpen | fanModify | fanCloseWrite)
		}
		if markErr := sysFanotifyMark(fd, fanMarkAdd|fanMarkDontFollow, m, fanAtFDCWD, p); markErr != nil {
			slog.Warn("execd fanotify mark failed", "path", p, "err", markErr)
			continue
		}
		marked = append(marked, p)
	}

	r.mu.Lock()
	r.watchPaths = marked
	r.available = true
	r.active = len(marked) > 0
	r.backend = "fanotify"
	if len(marked) == 0 {
		r.lastError = "no existing watch paths marked"
	} else {
		r.lastError = ""
	}
	r.mu.Unlock()

	if len(marked) == 0 {
		<-ctx.Done()
		return ctx.Err()
	}

	slog.Info("execd fanotify watcher active", "paths", len(marked))
	selfPID := os.Getpid()
	buf := make([]byte, 8192)
	const pollTimeout = 250 * time.Millisecond

	defer r.setState(true, false, "fanotify", "")

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ready, perr := waitFDReadable(fd, pollTimeout)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if perr != nil || !ready {
			continue
		}
		for {
			n, rerr := syscall.Read(fd, buf)
			if rerr != nil {
				if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) || errors.Is(rerr, syscall.EINTR) {
					break
				}
				r.setState(true, false, "fanotify", rerr.Error())
				return fmt.Errorf("fanotify read: %w", rerr)
			}
			if n <= 0 {
				break
			}
			offset := 0
			for offset+fanEventMetaSize <= n {
				hdr := buf[offset : offset+fanEventMetaSize]
				meta := fanotifyEventMetadata{
					EventLen:    binary.NativeEndian.Uint32(hdr[0:4]),
					Vers:        hdr[4],
					Reserved:    hdr[5],
					MetadataLen: binary.NativeEndian.Uint16(hdr[6:8]),
					Mask:        binary.NativeEndian.Uint64(hdr[8:16]),
					FD:          int32(binary.NativeEndian.Uint32(hdr[16:20])), // #nosec G115 -- kernel ABI __s32 fd (-1 for FAN_NOFD)
					PID:         int32(binary.NativeEndian.Uint32(hdr[20:24])), // #nosec G115 -- kernel ABI __s32 pid
				}
				if meta.EventLen < fanEventMetaSize || offset+int(meta.EventLen) > n {
					if meta.FD >= 0 {
						_ = syscall.Close(int(meta.FD))
					}
					break
				}
				offset += int(meta.EventLen)
				if meta.Vers != fanMetadataVer {
					if meta.FD >= 0 {
						_ = syscall.Close(int(meta.FD))
					}
					continue
				}
				if meta.Mask&fanQOverflow != 0 {
					if meta.FD >= 0 {
						_ = syscall.Close(int(meta.FD))
					}
					r.Emit(MaydayEvent{
						Access:   "overflow",
						Severity: "critical",
						Backend:  "fanotify",
						RawMask:  meta.Mask,
						Detail:   "FAN_Q_OVERFLOW: fanotify queue overflowed",
						TS:       time.Now().UTC(),
					})
					continue
				}

				var eventPath string
				if meta.FD >= 0 {
					if resolved, lerr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", meta.FD)); lerr == nil {
						eventPath = filepath.Clean(resolved)
					}
					_ = syscall.Close(int(meta.FD))
				}

				// Ignore our own daemon PID.
				if int(meta.PID) == selfPID || eventPath == "" {
					continue
				}

				access := "read"
				if meta.Mask&fanWriteOrMetaMask != 0 {
					access = "write"
				}
				procName := readProcComm(int(meta.PID))
				r.Emit(MaydayEvent{
					Path:     eventPath,
					PID:      int(meta.PID),
					Process:  procName,
					Access:   access,
					Severity: "critical",
					Backend:  "fanotify",
					RawMask:  meta.Mask,
					TS:       time.Now().UTC(),
				})
			}
		}
	}
}

func readProcComm(pid int) string {
	if pid <= 0 {
		return "unknown"
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return "unknown"
	}
	name := strings.TrimSpace(string(raw))
	if name == "" {
		return "unknown"
	}
	return name
}
