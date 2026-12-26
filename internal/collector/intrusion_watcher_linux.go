//go:build linux

package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func statCtimeNano(st *syscall.Stat_t) int64 {
	if st == nil {
		return 0
	}
	return st.Ctim.Nano()
}

type pollFD struct {
	FD      int32
	Events  int16
	Revents int16
}

const pollIN = 0x0001

// waitFDReadable blocks in Linux ppoll(2) for up to timeout waiting for fd to become readable,
// avoiding busy-polling timers while keeping instant event wakeup and clean cancellation checks.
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

const (
	inotifyWriteOrMetaMask = syscall.IN_MODIFY | syscall.IN_ATTRIB | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO
	inotifyAuxTamperMask = syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB
)

func inotifyWatchMask(metadataOnly bool) uint32 {
	if metadataOnly {
		// When fanotify is active (providing kernel PID-attributed OPEN/MODIFY), auxiliary
		// inotify watches for creations (new subdirs/files), deletions, renames/atomic swaps,
		// permission/metadata changes (IN_ATTRIB), and watch-target evictions that fanotify
		// does not report.
		return inotifyAuxTamperMask
	}
	return syscall.IN_MODIFY | syscall.IN_OPEN | inotifyWriteOrMetaMask
}

func (c *IntrusionCollector) shouldIgnoreInotifyEvent(full string, mask uint32, metadataOnly bool, now time.Time) bool {
	if full == "" {
		return true
	}
	// 1. Suppress vigil's own atomic config.Save() / Auto-TLS rotation target & temp paths.
	if c.isSelfWriteSuppressed(full, now) {
		return true
	}
	if metadataOnly && mask&inotifyAuxTamperMask == 0 {
		return true
	}
	// 2. Ignore benign .tmp / sedXXXXXX creation/metadata/cleanup strictly when an active
	// SuppressSelfWrite covers that target's directory (never keys/*, *.key, *.pem, or unsuppressed writes).
	if c.isBenignAtomicTempPath(full) && c.hasActiveSelfWriteForTemp(full, now) {
		return true
	}
	// 3. When running auxiliary inotify alongside fanotify, suppress duplicate PID 0 (unknown)
	// events within 2s of an already-emitted fanotify event for the same path/dir.
	if metadataOnly && c.hasRecentFanotifyEvent(full, now) {
		return true
	}
	// inotify cannot attribute PIDs; avoid false MAYDAY storms on read-only opens of
	// secret-free config.yaml or public *.crt certs, while ALWAYS alerting on config.yaml
	// containing plaintext secrets, vigil.env, ephemeral_web_token, private keys, and any write/meta event.
	if (c.isWatchedConfigReadSafePath(full) || c.isPublicTLSCertPath(full)) && mask&syscall.IN_OPEN != 0 && mask&inotifyWriteOrMetaMask == 0 {
		return true
	}
	return false
}

func (c *IntrusionCollector) runInotifyWatcher(ctx context.Context, existing []string, metadataOnly bool, ready ...chan struct{}) error {
	signalReady := makeReadySignaler(ready)
	defer signalReady()
	return c.runInotifyWatcherInternal(ctx, existing, metadataOnly, nil, signalReady)
}

func (c *IntrusionCollector) runInotifyWatcherInternal(
	ctx context.Context,
	existing []string,
	metadataOnly bool,
	onDynamicPath func(path string),
	onReady func(),
) error {
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		// Graceful fallback when inotify is unavailable/restricted.
		if onReady != nil {
			onReady()
		}
		return nil
	}
	defer syscall.Close(fd)

	// Pre-warm config.yaml plaintext-secret metadata cache BEFORE registering IN_OPEN watches
	// so checking isWatchedConfigReadSafePath on IN_OPEN never opens config.yaml recursively.
	c.mu.Lock()
	cfgDir := c.vigilConfigDir
	c.mu.Unlock()
	if cfgDir != "" {
		_ = c.configHasPlaintextSecretsCached(filepath.Join(cfgDir, "config.yaml"))
	}
	_ = c.configHasPlaintextSecretsCached("/etc/vigil/config.yaml")

	maydayQ := c.newAsyncMaydayQueue()
	defer maydayQ.closeAndWait()

	wdToPath := make(map[int]string)
	pathToWD := make(map[string]int)
	mask := inotifyWatchMask(metadataOnly)

	addWatch := func(p string, alertOnErr bool) {
		clean := filepath.Clean(p)
		if clean == "" {
			return
		}
		wd, werr := syscall.InotifyAddWatch(fd, clean, mask)
		if werr != nil {
			if alertOnErr && !errors.Is(werr, os.ErrNotExist) && !errors.Is(werr, syscall.ENOENT) {
				slog.Error("inotify watch registration failed", "path", clean, "err", werr)
				c.emitWatcherAlert("watch_error", "inotify", clean, werr.Error(), maydayQ.dispatch)
			}
			return
		}
		if prevWD, exists := pathToWD[clean]; exists && prevWD != wd {
			delete(wdToPath, prevWD)
		}
		wdToPath[wd] = clean
		pathToWD[clean] = wd
	}

	for _, p := range existing {
		addWatch(p, true)
	}
	if len(wdToPath) == 0 {
		if onReady != nil {
			onReady()
		}
		return nil
	}
	if !metadataOnly {
		slog.Info("canary watcher active", "backend", "inotify", "paths", len(wdToPath))
	}
	if onReady != nil {
		onReady()
	}

	buf := make([]byte, 8192)
	const pollTimeout = 250 * time.Millisecond

	for {
		if ctx.Err() != nil {
			return nil
		}
		ready, perr := waitFDReadable(fd, pollTimeout)
		if ctx.Err() != nil {
			return nil
		}
		if perr != nil || !ready {
			continue
		}
		for {
			n, err := syscall.Read(fd, buf)
			if err != nil || n <= 0 {
				break
			}
			batchSeen := make(map[string]uint32)
			var offset int
			for offset+syscall.SizeofInotifyEvent <= n {
				hdr := buf[offset : offset+syscall.SizeofInotifyEvent]
				ev := syscall.InotifyEvent{
					Wd:     int32(binary.NativeEndian.Uint32(hdr[0:4])), // #nosec G115 -- Linux kernel ABI defines inotify_event.wd as signed __s32 (-1 on IN_Q_OVERFLOW)
					Mask:   binary.NativeEndian.Uint32(hdr[4:8]),
					Cookie: binary.NativeEndian.Uint32(hdr[8:12]),
					Len:    binary.NativeEndian.Uint32(hdr[12:16]),
				}
				nameLen := int(ev.Len)
				end := offset + syscall.SizeofInotifyEvent + nameLen
				if nameLen < 0 || end > n {
					break
				}
				if ev.Wd == -1 || ev.Mask&syscall.IN_Q_OVERFLOW != 0 {
					slog.Error("inotify event queue overflow detected; security events may have been lost")
					c.emitWatcherAlert("queue_overflow", "inotify", "", "IN_Q_OVERFLOW: inotify event queue overflowed", maydayQ.dispatch)
					offset = end
					continue
				}

				nameBytes := buf[offset+syscall.SizeofInotifyEvent : end]
				name := strings.TrimRight(string(nameBytes), "\x00")
				watchedPath := wdToPath[int(ev.Wd)]
				full := watchedPath
				if name != "" {
					full = filepath.Join(watchedPath, name)
				}

				// Handle watch eviction/re-attachment (e.g., atomic rename replacing a directly watched inode).
				if ev.Mask&syscall.IN_IGNORED != 0 {
					delete(wdToPath, int(ev.Wd))
					if watchedPath != "" {
						if curWD, ok := pathToWD[watchedPath]; ok && curWD == int(ev.Wd) {
							delete(pathToWD, watchedPath)
						}
						if _, serr := os.Stat(watchedPath); serr == nil {
							addWatch(watchedPath, false)
							if onDynamicPath != nil {
								onDynamicPath(watchedPath)
							}
						}
					}
					offset = end
					continue
				}

				// Dynamically attach watches to newly created subdirectories and newly created/replaced sensitive files.
				if full != "" && ev.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
					if fi, serr := os.Stat(full); serr == nil {
						if fi.IsDir() {
							// Enumerate existing children BEFORE adding the dir watch so os.ReadDir
							// does not trigger a self-induced IN_OPEN event on the newly watched dir.
							entries, derr := os.ReadDir(full)
							addWatch(full, false)
							if onDynamicPath != nil {
								onDynamicPath(full)
							}
							if derr == nil {
								for _, e := range entries {
									child := filepath.Join(full, e.Name())
									if !e.IsDir() && c.shouldDirectWatchFile(child) {
										addWatch(child, false)
										if onDynamicPath != nil {
											onDynamicPath(child)
										}
									}
								}
							}
						} else if c.shouldDirectWatchFile(full) {
							addWatch(full, false)
							if onDynamicPath != nil {
								onDynamicPath(full)
							}
						}
					}
				}

				// Deduplicate identical (full, mask) kernel echoes emitted within the same read batch
				// when both a parent directory and a direct sensitive file inode are watched.
				effMask := ev.Mask & (syscall.IN_OPEN | inotifyWriteOrMetaMask)
				if full != "" && (effMask == 0 || batchSeen[full]&effMask != effMask) {
					batchSeen[full] |= effMask
					if !c.shouldIgnoreInotifyEvent(full, ev.Mask, metadataOnly, time.Now()) {
						_ = c.checkCanaryEventInternal(full, 0, "unknown", ev.Mask&inotifyWriteOrMetaMask != 0, maydayQ.dispatch)
					}
				}

				// If a watched target was moved or unlinked in place, re-attach if replaced on disk.
				if ev.Mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF) != 0 && watchedPath != "" {
					if _, serr := os.Stat(watchedPath); serr == nil {
						addWatch(watchedPath, false)
						if onDynamicPath != nil {
							onDynamicPath(watchedPath)
						}
					}
				}

				offset = end
				_ = binary.LittleEndian // keep import explicit for clarity
			}
		}
	}
}
