package web

import (
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	loginRateLimitMax        = 10
	loginRateLimitWindow     = 5 * time.Minute
	loginRateLimitMaxEntries = 4096
	loginMaxBodyBytes        = 4 << 10 // 4 KiB
)

type keyedMutexEntry struct {
	mu   sync.Mutex
	refs int
}

// keyedLocker serializes operations sharing a logical resource key and reclaims
// idle mutex entries when no waiters remain.
type keyedLocker struct {
	mu      sync.Mutex
	entries map[string]*keyedMutexEntry
}

func (k *keyedLocker) lock(key string) func() {
	k.mu.Lock()
	if k.entries == nil {
		k.entries = make(map[string]*keyedMutexEntry)
	}
	e, ok := k.entries[key]
	if !ok {
		e = &keyedMutexEntry{}
		k.entries[key] = e
	}
	e.refs++
	k.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.entries, key)
		}
		k.mu.Unlock()
	}
}

// rateLimitKey normalizes client IPs for rate-limiting, bucketing IPv6 addresses
// by their /64 prefix so hosts on a single /64 cannot evade limits by rotating interface IDs.
func rateLimitKey(rawIP string) string {
	s := strings.TrimSpace(strings.Trim(rawIP, "[]"))
	if s == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if prefix, pErr := addr.Prefix(64); pErr == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

type loginRateLimiter struct {
	mu         sync.Mutex
	maxFails   int
	window     time.Duration
	maxEntries int
	entries    map[string][]time.Time
}

func newLoginRateLimiter(maxFails int, window time.Duration, maxEntries int) *loginRateLimiter {
	if maxFails <= 0 {
		maxFails = loginRateLimitMax
	}
	if window <= 0 {
		window = loginRateLimitWindow
	}
	if maxEntries <= 0 {
		maxEntries = loginRateLimitMaxEntries
	}
	return &loginRateLimiter{
		maxFails:   maxFails,
		window:     window,
		maxEntries: maxEntries,
		entries:    make(map[string][]time.Time),
	}
}

func (l *loginRateLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	ts := l.entries[ip]
	if len(ts) == 0 {
		return nil
	}
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.entries, ip)
		return nil
	}
	l.entries[ip] = kept
	return kept
}

func (l *loginRateLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	key := rateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.pruneLocked(key, now)
	if len(kept) < l.maxFails {
		return true, 0
	}
	oldest := kept[0]
	retryAfter := oldest.Add(l.window).Sub(now)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (l *loginRateLimiter) recordFailure(ip string, now time.Time) {
	if l == nil {
		return
	}
	key := rateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.entries[key]; !exists && len(l.entries) >= l.maxEntries {
		// Sweep expired entries first to reclaim space.
		for k := range l.entries {
			l.pruneLocked(k, now)
		}
		// If still at capacity, evict the entry with the oldest last failure timestamp.
		if len(l.entries) >= l.maxEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, ts := range l.entries {
				last := ts[len(ts)-1]
				if oldestKey == "" || last.Before(oldestTime) {
					oldestKey = k
					oldestTime = last
				}
			}
			if oldestKey != "" {
				delete(l.entries, oldestKey)
			}
		}
	}
	kept := l.pruneLocked(key, now)
	if len(kept) < l.maxFails {
		kept = append(kept, now)
		l.entries[key] = kept
	}
}

func (l *loginRateLimiter) reset(ip string) {
	if l == nil {
		return
	}
	key := rateLimitKey(ip)
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

type metricsTokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// metricsRateLimiter enforces a bounded per-key token-bucket rate limit.
type metricsRateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	maxEntries int
	entries    map[string]*metricsTokenBucket
}

func newMetricsRateLimiter(ratePerMin float64, burst int, maxEntries int) *metricsRateLimiter {
	if ratePerMin <= 0 {
		ratePerMin = defaultMetricsPublicRatePerMin
	}
	if burst <= 0 {
		burst = defaultMetricsPublicBurst
	}
	if maxEntries <= 0 {
		maxEntries = defaultMetricsPublicMaxEntries
	}
	return &metricsRateLimiter{
		ratePerSec: ratePerMin / 60.0,
		burst:      float64(burst),
		maxEntries: maxEntries,
		entries:    make(map[string]*metricsTokenBucket),
	}
}

func (l *metricsRateLimiter) allow(rawIP string, now time.Time) (bool, time.Duration) {
	if l == nil || l.ratePerSec <= 0 || l.burst <= 0 {
		return true, 0
	}
	key := rateLimitKey(rawIP)
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.entries == nil {
		l.entries = make(map[string]*metricsTokenBucket)
	}
	b, exists := l.entries[key]
	if !exists {
		if len(l.entries) >= l.maxEntries {
			// Reclaim idle buckets that have fully refilled back to burst capacity.
			for k, cand := range l.entries {
				if cand == nil {
					delete(l.entries, k)
					continue
				}
				if elapsed := now.Sub(cand.lastSeen); elapsed > 0 && cand.tokens+elapsed.Seconds()*l.ratePerSec >= l.burst {
					delete(l.entries, k)
				}
			}
			// If still at capacity, evict the oldest-seen entry to keep memory strictly bounded.
			if len(l.entries) >= l.maxEntries {
				var oldestKey string
				var oldestTime time.Time
				for k, cand := range l.entries {
					if oldestKey == "" || cand.lastSeen.Before(oldestTime) {
						oldestKey = k
						oldestTime = cand.lastSeen
					}
				}
				if oldestKey != "" {
					delete(l.entries, oldestKey)
				}
			}
		}
		b = &metricsTokenBucket{
			tokens:   l.burst,
			lastSeen: now,
		}
		l.entries[key] = b
	} else if elapsed := now.Sub(b.lastSeen); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed.Seconds()*l.ratePerSec)
		b.lastSeen = now
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	needed := 1.0 - b.tokens
	waitSec := needed / l.ratePerSec
	retryAfter := time.Duration(math.Ceil(waitSec * float64(time.Second)))
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func writeRateLimitExceeded(w http.ResponseWriter, retryAfter time.Duration, msg string) {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, msg)
}

func tryAcquireSlot(sem chan struct{}, w http.ResponseWriter, retryAfterSec int, msg string) (func(), bool) {
	if sem == nil {
		return func() {}, true
	}
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	default:
		if retryAfterSec < 1 {
			retryAfterSec = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
		writeError(w, http.StatusTooManyRequests, msg)
		return nil, false
	}
}

func allowRateLimit(limiter *metricsRateLimiter, key string, now time.Time, w http.ResponseWriter, msg string) bool {
	if limiter == nil {
		return true
	}
	if allowed, retryAfter := limiter.allow(key, now); !allowed {
		writeRateLimitExceeded(w, retryAfter, msg)
		return false
	}
	return true
}

func acquireOperationLimit(sem chan struct{}, limiter *metricsRateLimiter, key string, w http.ResponseWriter, busyMsg, rateMsg string) (func(), bool) {
	release, ok := tryAcquireSlot(sem, w, 5, busyMsg)
	if !ok {
		return nil, false
	}
	if !allowRateLimit(limiter, key, time.Now(), w, rateMsg) {
		release()
		return nil, false
	}
	return release, true
}

func tryClaimInFlight(m *sync.Map, key string) (func(), bool) {
	if m == nil {
		return func() {}, true
	}
	if _, loaded := m.LoadOrStore(key, struct{}{}); loaded {
		return nil, false
	}
	return func() { m.Delete(key) }, true
}
