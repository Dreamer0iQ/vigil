package collector

import (
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vigil/internal/core"
	"vigil/internal/execsafe"
)

const (
	maxFullHashLogBytes       int64 = 256 << 20 // 256 MiB O(1)-memory streaming SHA-256 ceiling for tracked logs
	logHashSampleBytes              = 4096
	logDenseStrideCount             = 64
	externalDecompressTimeout       = 2 * time.Second
)

var (
	logFullHashMaxBytes     int64 = maxFullHashLogBytes // Full streaming SHA-256 up to 256 MiB; dense stride checkpoints above.
	extDecompressLookPathFn       = execsafe.LookPath
	extDecompressCommandFn        = func(ctx context.Context, bin string, args ...string) (*exec.Cmd, error) {
		return execsafe.CommandContext(ctx, []string{"zstd", "xz"}, bin, args...)
	}
)

// AuditLogIntegrity compares current inode, size, and rolling prefix/tail hashes against
// previous snapshots to detect truncation without rotation, inode swaps, equal-size in-place
// scrubbing, missing logs, and stopped journald. Serialized for concurrent callers.
func (c *IntrusionCollector) AuditLogIntegrity(ctx context.Context) []LogIntegrityFinding {
	c.logAuditMu.Lock()
	defer c.logAuditMu.Unlock()

	c.mu.Lock()
	paths := append([]string(nil), c.watchLogPaths...)
	journaldFn := c.journaldCheckFn
	c.mu.Unlock()

	now := time.Now().UTC()
	findings := make([]LogIntegrityFinding, 0)

	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			c.mu.Lock()
			_, had := c.logStates[p]
			c.mu.Unlock()
			if had {
				findings = append(findings, LogIntegrityFinding{
					Path:     p,
					Kind:     "missing",
					Detail:   fmt.Sprintf("watched log %s disappeared", p),
					Severity: core.SeverityHigh,
				})
			}
			continue
		}

		var inode uint64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			inode = st.Ino
		}
		size := fi.Size()

		c.mu.Lock()
		prev, existed := c.logStates[p]
		c.mu.Unlock()

		prefixHash, prefixLen, tailOffset, tailHash, tailLen, fullHash, fullLen, midCheckpoints := snapshotLogHashes(p, size)
		nextState := LogState{
			Path:           p,
			Inode:          inode,
			Size:           size,
			PrefixHash:     prefixHash,
			PrefixLen:      prefixLen,
			TailOffset:     tailOffset,
			TailHash:       tailHash,
			TailLen:        tailLen,
			FullHash:       fullHash,
			FullLen:        fullLen,
			MidCheckpoints: midCheckpoints,
			CheckedAt:      now,
		}

		if !existed {
			c.mu.Lock()
			c.logStates[p] = nextState
			c.mu.Unlock()
			continue
		}

		if inode != 0 && prev.Inode != 0 && inode != prev.Inode {
			// Check whether legitimate log rotation created <path>.1 or <path>.1.gz with inode/content continuity.
			if !c.hasRecentRotatedSiblingForState(p, now, inode, prev) {
				findings = append(findings, LogIntegrityFinding{
					Path:      p,
					Kind:      "inode_swap",
					Detail:    fmt.Sprintf("log %s inode swapped (%d -> %d) without rotation artifact", p, prev.Inode, inode),
					PrevInode: prev.Inode,
					CurrInode: inode,
					PrevSize:  prev.Size,
					CurrSize:  size,
					Severity:  core.SeverityCritical,
				})
			}
			c.mu.Lock()
			c.logStates[p] = nextState
			c.mu.Unlock()
			continue
		}

		if size < prev.Size {
			// Handle logrotate copytruncate: if a freshly rotated sibling exists within 120s
			// with verified continuity, treat the size reset as legitimate rotation.
			if !c.hasRotatedSiblingForStateWithin(p, now, 120*time.Second, inode, prev) {
				findings = append(findings, LogIntegrityFinding{
					Path:      p,
					Kind:      "truncated",
					Detail:    fmt.Sprintf("log %s truncated (%d -> %d bytes) on same inode %d", p, prev.Size, size, inode),
					PrevInode: prev.Inode,
					CurrInode: inode,
					PrevSize:  prev.Size,
					CurrSize:  size,
					Severity:  core.SeverityCritical,
				})
			}
			c.mu.Lock()
			c.logStates[p] = nextState
			c.mu.Unlock()
			continue
		}

		// Same inode and size >= prev.Size: verify prefix, tail, and full/checkpoint hashes at prev.Size
		// to catch equal-size or larger in-place scrubbing/overwrites anywhere in prior log history.
		if prev.Size > 0 && !verifyLogStateContinuity(p, prev) {
			findings = append(findings, LogIntegrityFinding{
				Path:      p,
				Kind:      "in_place_tamper",
				Detail:    fmt.Sprintf("log %s modified in-place on same inode %d (size %d -> %d)", p, inode, prev.Size, size),
				PrevInode: prev.Inode,
				CurrInode: inode,
				PrevSize:  prev.Size,
				CurrSize:  size,
				Severity:  core.SeverityCritical,
			})
		}

		c.mu.Lock()
		c.logStates[p] = nextState
		c.mu.Unlock()
	}

	if journaldFn != nil && !journaldFn(ctx) {
		findings = append(findings, LogIntegrityFinding{
			Path:     "systemd-journald",
			Kind:     "journald_stopped",
			Detail:   "systemd-journald is not active",
			Severity: core.SeverityHigh,
		})
	}

	return findings
}

func snapshotLogHashes(path string, size int64) (
	prefixHash string, prefixLen int64,
	tailOffset int64, tailHash string, tailLen int64,
	fullHash string, fullLen int64,
	midCheckpoints []LogHashCheckpoint,
) {
	if size <= 0 {
		return
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	if size <= logFullHashMaxBytes {
		// Single streaming pass over [0..size): compute prefix (first 4 KiB),
		// tail (last 4 KiB), and full streaming SHA-256 without buffering the file.
		fullH := sha256.New()
		pCap := size
		if pCap > logHashSampleBytes {
			pCap = logHashSampleBytes
		}
		prefixBuf := make([]byte, 0, pCap)
		tailBuf := make([]byte, 0, logHashSampleBytes)
		buf := make([]byte, 32*1024)
		var total int64
		lr := io.LimitReader(f, size)
		for {
			n, rerr := lr.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				_, _ = fullH.Write(chunk)
				if int64(len(prefixBuf)) < pCap {
					need := int(pCap) - len(prefixBuf)
					if need > n {
						need = n
					}
					prefixBuf = append(prefixBuf, chunk[:need]...)
				}
				if n >= logHashSampleBytes {
					tailBuf = append(tailBuf[:0], chunk[n-logHashSampleBytes:]...)
				} else if len(tailBuf)+n <= logHashSampleBytes {
					tailBuf = append(tailBuf, chunk...)
				} else {
					drop := len(tailBuf) + n - logHashSampleBytes
					copy(tailBuf, tailBuf[drop:])
					tailBuf = append(tailBuf[:len(tailBuf)-drop], chunk...)
				}
				total += int64(n)
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				return "", 0, 0, "", 0, "", 0, nil
			}
		}
		if total > 0 {
			fullLen = total
			fullHash = hex.EncodeToString(fullH.Sum(nil))[:16]
			if len(prefixBuf) > 0 {
				prefixHash = hashSliceHex16(prefixBuf)
				prefixLen = int64(len(prefixBuf))
			}
			if len(tailBuf) > 0 {
				tailLen = int64(len(tailBuf))
				tailOffset = total - tailLen
				tailHash = hashSliceHex16(tailBuf)
			}
		}
		return
	}

	// Very large log (> 256 MiB): hash prefix 4 KiB, tail 4 KiB, and dense stride checkpoints
	// across the interior so mid-file tampering faces dense coverage with bounded I/O.
	pBuf := make([]byte, logHashSampleBytes)
	if n, rerr := f.ReadAt(pBuf, 0); n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
		prefixHash = hashSliceHex16(pBuf[:n])
		prefixLen = int64(n)
	}

	tOff := size - logHashSampleBytes
	if tOff < 0 {
		tOff = 0
	}
	tBuf := make([]byte, size-tOff)
	if n, rerr := f.ReadAt(tBuf, tOff); n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
		tailOffset = tOff
		tailHash = hashSliceHex16(tBuf[:n])
		tailLen = int64(n)
	}

	step := size / logDenseStrideCount
	if step < logHashSampleBytes {
		step = logHashSampleBytes
	}
	cpBuf := make([]byte, logHashSampleBytes)
	for off := step; off < tOff; off += step {
		want := int64(logHashSampleBytes)
		if off+want > tOff {
			want = tOff - off
		}
		if off < logHashSampleBytes || want <= 0 {
			continue
		}
		if n, rerr := f.ReadAt(cpBuf[:want], off); n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
			midCheckpoints = append(midCheckpoints, LogHashCheckpoint{
				Offset: off,
				Len:    int64(n),
				Hash:   hashSliceHex16(cpBuf[:n]),
			})
		}
	}
	return
}

func verifyLogStateContinuity(path string, prev LogState) bool {
	if prev.PrefixHash == "" && prev.TailHash == "" && prev.FullHash == "" && len(prev.MidCheckpoints) == 0 {
		return true
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		// Fail closed: an unreadable, symlink-swapped, or non-regular tracked log is tamper.
		return false
	}
	defer func() { _ = f.Close() }()

	if prev.PrefixLen > 0 && prev.PrefixHash != "" {
		buf := make([]byte, prev.PrefixLen)
		n, rerr := f.ReadAt(buf, 0)
		if int64(n) < prev.PrefixLen || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			return false
		}
		if hashSliceHex16(buf) != prev.PrefixHash {
			return false
		}
	}
	if prev.TailLen > 0 && prev.TailHash != "" {
		buf := make([]byte, prev.TailLen)
		n, rerr := f.ReadAt(buf, prev.TailOffset)
		if int64(n) < prev.TailLen || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			return false
		}
		if hashSliceHex16(buf) != prev.TailHash {
			return false
		}
	}
	if prev.FullLen > 0 && prev.FullHash != "" {
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return false
		}
		h := sha256.New()
		streamBuf := make([]byte, 32*1024)
		n, cerr := io.CopyBuffer(h, io.LimitReader(f, prev.FullLen), streamBuf)
		if cerr != nil || n < prev.FullLen {
			return false
		}
		if hex.EncodeToString(h.Sum(nil))[:16] != prev.FullHash {
			return false
		}
	}
	for _, cp := range prev.MidCheckpoints {
		if cp.Len <= 0 || cp.Hash == "" {
			continue
		}
		buf := make([]byte, cp.Len)
		n, rerr := f.ReadAt(buf, cp.Offset)
		if int64(n) < cp.Len || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			return false
		}
		if hashSliceHex16(buf) != cp.Hash {
			return false
		}
	}
	return true
}

func hasMatchingFilePrefix(path string, prefixHash string, prefixLen int64) bool {
	if prefixHash == "" || prefixLen <= 0 {
		return true
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, prefixLen)
	n, rerr := io.ReadFull(f, buf)
	if int64(n) < prefixLen || (rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF)) {
		return false
	}
	return hashSliceHex16(buf) == prefixHash
}

func (c *IntrusionCollector) isConsumedRotatedSibling(id rotatedSiblingID, now time.Time) bool {
	if id.ino == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.consumedRotatedSiblings) == 0 {
		return false
	}
	if ts, ok := c.consumedRotatedSiblings[id]; ok {
		if now.Sub(ts) <= 24*time.Hour {
			return true
		}
		delete(c.consumedRotatedSiblings, id)
	}
	return false
}

func (c *IntrusionCollector) markConsumedRotatedSibling(id rotatedSiblingID, now time.Time) {
	if id.ino == 0 {
		return
	}
	c.mu.Lock()
	if c.consumedRotatedSiblings == nil {
		c.consumedRotatedSiblings = make(map[rotatedSiblingID]time.Time)
	}
	if len(c.consumedRotatedSiblings) > 256 {
		for k, ts := range c.consumedRotatedSiblings {
			if now.Sub(ts) > 24*time.Hour {
				delete(c.consumedRotatedSiblings, k)
			}
		}
	}
	c.consumedRotatedSiblings[id] = now
	c.mu.Unlock()
}

func (c *IntrusionCollector) hasRecentRotatedSiblingForState(path string, now time.Time, liveInode uint64, prev LogState) bool {
	return c.hasRotatedSiblingForStateWithin(path, now, 2*time.Hour, liveInode, prev)
}

func (c *IntrusionCollector) hasRotatedSiblingForStateWithin(path string, now time.Time, maxAge time.Duration, liveInode uint64, prev LogState) bool {
	ok, sid := hasRotatedSiblingWithinChecked(path, now, maxAge, liveInode, prev, func(id rotatedSiblingID) bool {
		return c.isConsumedRotatedSibling(id, now)
	})
	if ok {
		c.markConsumedRotatedSibling(sid, now)
	}
	return ok
}

func isCompressedLogSibling(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".gz") ||
		strings.HasSuffix(lower, ".xz") ||
		strings.HasSuffix(lower, ".zst") ||
		strings.HasSuffix(lower, ".bz2")
}

// minGzipUncompressedBytes computes the minimum number of real decompressed bytes a
// rotated .gz/.bz2 sibling must yield so 20-byte magic stubs and empty archives are rejected.
func minGzipUncompressedBytes(prevSize int64) int64 {
	if prevSize < 256 {
		req := prevSize / 2
		if req < 16 {
			req = 16
		}
		return req
	}
	req := prevSize / 4
	if req < 256 {
		req = 256
	}
	if req > 65536 {
		req = 65536
	}
	return req
}

func readMinUncompressedBytesWithPrefix(r io.Reader, minReq int64, prefixHash string, prefixLen int64) bool {
	need := minReq
	if prefixHash != "" && prefixLen > need {
		need = prefixLen
	}
	var total int64
	var prefixBuf []byte
	if prefixHash != "" && prefixLen > 0 {
		prefixBuf = make([]byte, 0, prefixLen)
	}
	buf := make([]byte, 8192)
	for total < need {
		want := need - total
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		n, rerr := r.Read(buf[:want])
		if n > 0 {
			if len(prefixBuf) < cap(prefixBuf) {
				rem := cap(prefixBuf) - len(prefixBuf)
				take := n
				if take > rem {
					take = rem
				}
				prefixBuf = append(prefixBuf, buf[:take]...)
			}
			total += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return false
		}
	}
	if total < minReq {
		return false
	}
	if prefixHash != "" && prefixLen > 0 {
		if int64(len(prefixBuf)) < prefixLen || hashSliceHex16(prefixBuf) != prefixHash {
			return false
		}
	}
	return true
}

// hasValidGzipSiblingContinuity opens path as a regular file, decompresses it via compress/gzip.NewReader,
// and confirms it yields at least minGzipUncompressedBytes(prevSize) real uncompressed bytes
// without header or DEFLATE stream errors. Reading is bounded to minRequired bytes (<=64 KiB)
// so large rotated logs or gzip bombs cannot cause excessive CPU or memory usage.
func hasValidGzipSiblingContinuity(path string, prevSize int64, prefixHash string, prefixLen int64) bool {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer func() { _ = gz.Close() }()

	return readMinUncompressedBytesWithPrefix(gz, minGzipUncompressedBytes(prevSize), prefixHash, prefixLen)
}

// hasValidBzip2SiblingContinuity opens path as a regular file, decompresses it via compress/bzip2.NewReader,
// and confirms it yields at least minGzipUncompressedBytes(prevSize) real uncompressed bytes
// without bzip2 header or stream errors (bounded to <=64 KiB).
func hasValidBzip2SiblingContinuity(path string, prevSize int64, prefixHash string, prefixLen int64) bool {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	bz := bzip2.NewReader(f)
	return readMinUncompressedBytesWithPrefix(bz, minGzipUncompressedBytes(prevSize), prefixHash, prefixLen)
}

// hasValidExternalCompressedSiblingContinuity invokes `<bin> -dc` (zstd or xz) with a
// bounded 2s timeout when installed, feeding the regular file over stdin (no path flag
// injection or symlink TOCTOU) and reading at most 4 KiB via io.LimitReader to verify
// actual prefix hash continuity against prev.PrefixHash. Returns handled=false only when
// the binary is not installed on PATH; when installed, fails closed on any decompression
// error, non-zero exit status, or prefix hash mismatch (defeating magic+random-bytes decoys).
func hasValidExternalCompressedSiblingContinuity(path, bin string, prevSize int64, prefixHash string, prefixLen int64) (handled bool, valid bool) {
	if bin != "zstd" && bin != "xz" {
		return false, false
	}
	binPath, err := extDecompressLookPathFn(bin)
	if err != nil {
		return false, false
	}
	if filepath.Base(binPath) != bin {
		return true, false
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		return true, false
	}
	defer func() { _ = f.Close() }()

	hasPrefix := prefixHash != "" && prefixLen > 0
	want := prefixLen
	if !hasPrefix {
		want = minGzipUncompressedBytes(prevSize)
	}
	if want > logHashSampleBytes {
		want = logHashSampleBytes
	}
	if want <= 0 {
		want = 16
	}

	ctx, cancel := context.WithTimeout(context.Background(), externalDecompressTimeout)
	defer cancel()

	cmd, err := extDecompressCommandFn(ctx, bin, "-dc")
	if err != nil {
		return true, false
	}
	cmd.Stdin = f
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return true, false
	}
	if err := cmd.Start(); err != nil {
		return true, false
	}

	buf := make([]byte, want)
	n, readErr := io.ReadFull(io.LimitReader(stdout, want), buf)

	if hasPrefix {
		// If the decompressor already reached EOF while filling the prefix sample, wait
		// cleanly without cancelling so corrupt trailers/checksums fail closed on waitErr.
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			waitErr := cmd.Wait()
			if waitErr != nil || int64(n) < want || prefixLen > int64(n) {
				return true, false
			}
			return true, hashSliceHex16(buf[:prefixLen]) == prefixHash
		}
		// Stop the decompressor once the verified prefix sample has been read so huge
		// rotated logs return immediately without decompressing gigabytes.
		cancel()
		_ = cmd.Wait()
		if int64(n) < want {
			return true, false
		}
		if readErr != nil {
			return true, false
		}
		if prefixLen > int64(n) {
			return true, false
		}
		return true, hashSliceHex16(buf[:prefixLen]) == prefixHash
	}

	// When no prefix hash was recorded, drain the decompressed stream under the bounded
	// timeout and ALWAYS require a clean exit status (waitErr == nil) fail-closed.
	if int64(n) < want || (readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF)) {
		cancel()
		_ = cmd.Wait()
		return true, false
	}
	_, drainErr := io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	if drainErr != nil || waitErr != nil {
		return true, false
	}
	return true, true
}

func hasRotatedSiblingWithinChecked(
	path string,
	now time.Time,
	maxAge time.Duration,
	liveInode uint64,
	prev LogState,
	isConsumed func(rotatedSiblingID) bool,
) (bool, rotatedSiblingID) {
	today := now.Format("20060102")
	yesterday := now.AddDate(0, 0, -1).Format("20060102")
	candidates := []string{
		path + ".1",
		path + ".1.gz",
		path + ".1.xz",
		path + ".1.zst",
		path + ".1.bz2",
		path + ".0",
		path + "-" + today,
		path + "-" + yesterday,
	}
	for _, pat := range []string{
		path + "-" + today + "*",
		path + "-" + yesterday + "*",
	} {
		if matches, err := filepath.Glob(pat); err == nil {
			candidates = append(candidates, matches...)
		}
	}
	prevSize := prev.Size
	minUncompressed := prevSize / 4
	if minUncompressed < 1 {
		minUncompressed = 1
	}
	for _, cand := range candidates {
		fi, err := os.Lstat(cand)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
			continue
		}
		var candIno uint64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			candIno = st.Ino
			if liveInode != 0 && candIno == liveInode {
				continue
			}
		}
		sid := rotatedSiblingID{ino: candIno, size: fi.Size(), mtimeNano: fi.ModTime().UnixNano()}
		if isConsumed != nil && isConsumed(sid) {
			continue
		}
		age := now.Sub(fi.ModTime())
		if age < -time.Minute || age > maxAge {
			continue
		}
		if isCompressedLogSibling(cand) {
			lowerCand := strings.ToLower(cand)
			switch {
			case strings.HasSuffix(lowerCand, ".gz"):
				if !hasValidGzipSiblingContinuity(cand, prevSize, prev.PrefixHash, prev.PrefixLen) {
					continue
				}
				return true, sid
			case strings.HasSuffix(lowerCand, ".bz2"):
				if !hasValidBzip2SiblingContinuity(cand, prevSize, prev.PrefixHash, prev.PrefixLen) {
					continue
				}
				return true, sid
			case strings.HasSuffix(lowerCand, ".zst"):
				if handled, ok := hasValidExternalCompressedSiblingContinuity(cand, "zstd", prevSize, prev.PrefixHash, prev.PrefixLen); handled && ok {
					return true, sid
				}
				// Fail closed when zstd is unavailable or fails decompression/prefix verification;
				// never accept unverified magic+random-byte decoys.
				continue
			default: // .xz
				if handled, ok := hasValidExternalCompressedSiblingContinuity(cand, "xz", prevSize, prev.PrefixHash, prev.PrefixLen); handled && ok {
					return true, sid
				}
				// Fail closed when xz is unavailable or fails decompression/prefix verification;
				// never accept unverified magic+random-byte decoys.
				continue
			}
		}
		if fi.Size() < minUncompressed {
			continue
		}
		// Require either exact inode continuity (rename rotation) or verified content prefix continuity.
		if prev.Inode != 0 && candIno == prev.Inode {
			return true, sid
		}
		if prev.PrefixHash != "" && prev.PrefixLen > 0 {
			if !hasMatchingFilePrefix(cand, prev.PrefixHash, prev.PrefixLen) {
				continue
			}
		}
		return true, sid
	}
	return false, rotatedSiblingID{}
}

func defaultJournaldActive(ctx context.Context) bool {
	// Skip false alarms on non-systemd environments / containers.
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return true
	}
	if _, err := execsafe.LookPath("systemctl"); err != nil {
		return true
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd, err := execsafe.CommandContext(tctx, []string{"systemctl"}, "systemctl", "is-active", "--quiet", "systemd-journald")
	if err != nil {
		return false
	}
	return cmd.Run() == nil
}
