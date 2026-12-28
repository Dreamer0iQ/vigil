package collector

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

var (
	reAccessLog  = regexp.MustCompile(`^([0-9a-fA-F.:]+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"[A-Z]+\s+([^\s"]+)\s+HTTP/[^"]+"\s+(\d{3})\s+(\d+|-)`)
	reSeqIDPath  = regexp.MustCompile(`/[a-zA-Z0-9_-]+/(\d+)(?:\b|/|\?)`)
	reSeqIDQuery = regexp.MustCompile(`(?i)[?&]([a-zA-Z0-9_-]*id)=(\d+)(?:\b|&|$)`)
)

func ddosGetHeaderFirst(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) {
			for _, v := range vals {
				if s := strings.TrimSpace(v); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func ddosGetHeaderAll(headers map[string][]string, name string) []string {
	var out []string
	for k, vals := range headers {
		if strings.EqualFold(k, name) {
			for _, v := range vals {
				if s := strings.TrimSpace(v); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func ddosWalkXFFRightToLeft(headers map[string][]string, isTrusted func(ip string) bool) string {
	xffVals := ddosGetHeaderAll(headers, "X-Forwarded-For")
	if len(xffVals) == 0 {
		return ""
	}
	var hops []string
	for _, val := range xffVals {
		for _, part := range strings.Split(val, ",") {
			if s := strings.TrimSpace(part); s != "" {
				hops = append(hops, s)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		norm, addr, ok := ddosNormalizeIP(hops[i])
		if !ok {
			// Stop on malformed hop; never skip attacker garbage to trust earlier spoofed entries.
			return ""
		}
		if isTrusted != nil && isTrusted(norm) {
			continue
		}
		if ddosIsDisallowedForwardedAddr(addr) {
			// Reject spoofed loopback/link-local/unspecified IPs from forwarded headers.
			return ""
		}
		return norm
	}
	return ""
}

func (c *DDOSLogsCollector) ddosIsConfiguredTrustedProxy(ip string) bool {
	if tp, ok := c.guard.(trustedProxyChecker); ok && tp.IsTrustedProxyIP(ip) {
		return true
	}
	return false
}

// ddosExtractRealClientIP honors provider-specific real-IP headers ONLY when the peer IP belongs
// to that specific provider's CIDRs (or explicitly configured TrustedProxies for X-Real-IP),
// walks X-Forwarded-For right-to-left skipping only trusted proxy/CDN hops, and rejects
// loopback, link-local, and unspecified IPs extracted from forwarded headers.
func (c *DDOSLogsCollector) ddosExtractRealClientIP(peerIP string, headers map[string][]string) string {
	if len(headers) == 0 {
		return ""
	}
	peerNorm, peerAddr, ok := ddosNormalizeIP(peerIP)
	if !ok {
		return ""
	}

	trySingleHeader := func(name string) (string, bool) {
		raw := ddosGetHeaderFirst(headers, name)
		if raw == "" {
			return "", false
		}
		norm, addr, valid := ddosNormalizeIP(raw)
		if !valid || ddosIsDisallowedForwardedAddr(addr) || c.isTrustedProxyOrCDN(norm) {
			return "", false
		}
		return norm, true
	}

	if ddosIsCloudflareAddr(peerAddr) {
		if ip, ok := trySingleHeader("CF-Connecting-IP"); ok {
			return ip
		}
		if ip, ok := trySingleHeader("True-Client-IP"); ok {
			return ip
		}
	} else if ddosIsFastlyAddr(peerAddr) {
		if ip, ok := trySingleHeader("Fastly-Client-IP"); ok {
			return ip
		}
	}

	if c.ddosIsConfiguredTrustedProxy(peerNorm) {
		if ip, ok := trySingleHeader("X-Real-IP"); ok {
			return ip
		}
	}

	return ddosWalkXFFRightToLeft(headers, c.isTrustedProxyOrCDN)
}

func ddosParseCLFTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"02/Jan/2006:15:04:05 -0700",
		"02/Jan/2006:15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

func ddosParseJSONTimestamp(raw any) (time.Time, bool) {
	switch v := raw.(type) {
	case float64:
		if v <= 1e9 || v >= 1e11 {
			return time.Time{}, false
		}
		sec := int64(v)
		nsec := int64((v - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006/01/02 15:04:05"} {
			if ts, err := time.Parse(layout, s); err == nil {
				return ts.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func ddosParseAccessLogLineWithTS(line string) (ip string, headers map[string][]string, uri, statusStr string, bytesSent int64, ts time.Time, hasTS bool, ok bool) {
	if m := reAccessLog.FindStringSubmatch(line); len(m) >= 6 {
		b, _ := strconv.ParseInt(m[5], 10, 64)
		parsedTS, parsedHasTS := ddosParseCLFTimestamp(m[2])
		return m[1], nil, m[3], m[4], b, parsedTS, parsedHasTS, true
	}
	trimmed := strings.TrimSpace(line)
	if len(trimmed) > 2 && trimmed[0] == '{' {
		var entry struct {
			TS      any `json:"ts"`
			Request struct {
				ClientIP string              `json:"client_ip"`
				RemoteIP string              `json:"remote_ip"`
				URI      string              `json:"uri"`
				Headers  map[string][]string `json:"headers"`
			} `json:"request"`
			Status int   `json:"status"`
			Size   int64 `json:"size"`
		}
		if err := json.Unmarshal([]byte(trimmed), &entry); err == nil && entry.Request.URI != "" {
			addr := entry.Request.ClientIP
			if addr == "" {
				addr = entry.Request.RemoteIP
			}
			if addr != "" {
				parsedTS, parsedHasTS := ddosParseJSONTimestamp(entry.TS)
				return addr, entry.Request.Headers, entry.Request.URI, strconv.Itoa(entry.Status), entry.Size, parsedTS, parsedHasTS, true
			}
		}
	}
	return "", nil, "", "", 0, time.Time{}, false, false
}

func ddosParseAccessLogLine(line string) (ip string, headers map[string][]string, uri, statusStr string, bytesSent int64, ok bool) {
	ip, headers, uri, statusStr, bytesSent, _, _, ok = ddosParseAccessLogLineWithTS(line)
	return ip, headers, uri, statusStr, bytesSent, ok
}

func parseAccessLogLine(line string) (ip, uri, statusStr string, bytesSent int64, ok bool) {
	ip, _, uri, statusStr, bytesSent, ok = ddosParseAccessLogLine(line)
	return ip, uri, statusStr, bytesSent, ok
}

func ddosHexDigit(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// ddosPercentDecodeOnce decodes valid %XX hex sequences while preserving malformed '%' literals
// so an attacker cannot disable decoding by appending a stray '%'.
func ddosPercentDecodeOnce(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := ddosHexDigit(s[i+1]); ok1 {
				if lo, ok2 := ddosHexDigit(s[i+2]); ok2 {
					b.WriteByte((hi << 4) | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func ddosMatchesRawTraversal(u string) bool {
	if strings.Contains(u, "../") ||
		strings.Contains(u, `..\`) ||
		strings.Contains(u, `\..`) ||
		strings.Contains(u, "/..;") ||
		strings.Contains(u, `\..;`) ||
		strings.HasPrefix(u, "..;") {
		return true
	}
	pathPart := u
	if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	return pathPart == ".." ||
		strings.HasSuffix(pathPart, "/..") ||
		strings.HasSuffix(pathPart, `\..`)
}

// isPathTraversalURI reports whether uri contains directory traversal indicators,
// iteratively percent-decoding up to 2 passes to catch encoded, double-encoded,
// mixed-encoded (%2f/%2e/%252f/%5c), backslash, trailing /.., and /..;/ semicolon forms.
func isPathTraversalURI(uri string) bool {
	cur := strings.ToLower(strings.TrimSpace(uri))
	if cur == "" {
		return false
	}
	if strings.Contains(cur, "%2e%2e") || ddosMatchesRawTraversal(cur) {
		return true
	}
	for pass := 0; pass < 2; pass++ {
		next := strings.ToLower(ddosPercentDecodeOnce(cur))
		if next == cur {
			break
		}
		cur = next
		if strings.Contains(cur, "%2e%2e") || ddosMatchesRawTraversal(cur) {
			return true
		}
	}
	return false
}

type trustedProxyChecker interface {
	IsTrustedProxyIP(ip string) bool
}

func (c *DDOSLogsCollector) isTrustedProxyOrCDN(ip string) bool {
	if policy.IsKnownCDNIP(ip) {
		return true
	}
	if tp, ok := c.guard.(trustedProxyChecker); ok && tp.IsTrustedProxyIP(ip) {
		return true
	}
	return false
}

func ddosExtractNumericIDTarget(uri string) (prefix string, id int, ok bool) {
	pathPart := uri
	if qIdx := strings.IndexByte(pathPart, '?'); qIdx >= 0 {
		pathPart = pathPart[:qIdx]
	}
	if loc := reSeqIDPath.FindStringSubmatchIndex(pathPart); len(loc) >= 4 {
		idStr := pathPart[loc[2]:loc[3]]
		if parsed, err := strconv.Atoi(idStr); err == nil {
			return pathPart[:loc[2]], parsed, true
		}
	}
	if qm := reSeqIDQuery.FindStringSubmatch(uri); len(qm) >= 3 {
		if parsed, err := strconv.Atoi(qm[2]); err == nil {
			return pathPart + "?" + strings.ToLower(qm[1]) + "=", parsed, true
		}
	}
	return "", 0, false
}

func ddosPruneAndEvictBytesWindow(m map[string][]timedBytes, key string, cutoff time.Time) {
	if _, exists := m[key]; exists || len(m) < maxTrackedWindowIPs {
		return
	}
	for k, list := range m {
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep >= len(list) {
			delete(m, k)
		} else if keep > 0 {
			m[k] = append(list[:0], list[keep:]...)
		}
	}
	for len(m) >= maxTrackedWindowIPs {
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, list := range m {
			last := time.Time{}
			if len(list) > 0 {
				last = list[len(list)-1].ts
			}
			if first || last.Before(oldestTS) {
				oldestKey = k
				oldestTS = last
				first = false
			}
		}
		delete(m, oldestKey)
	}
}

func ddosPruneAndEvictSeqWindow(m map[string][]timedSeqID, key string, cutoff time.Time) {
	if _, exists := m[key]; exists || len(m) < maxTrackedWindowIPs {
		return
	}
	for k, list := range m {
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep >= len(list) {
			delete(m, k)
		} else if keep > 0 {
			m[k] = append(list[:0], list[keep:]...)
		}
	}
	for len(m) >= maxTrackedWindowIPs {
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, list := range m {
			last := time.Time{}
			if len(list) > 0 {
				last = list[len(list)-1].ts
			}
			if first || last.Before(oldestTS) {
				oldestKey = k
				oldestTS = last
				first = false
			}
		}
		delete(m, oldestKey)
	}
}

func ddosNormalizeFloodPath(uri string) string {
	p := strings.TrimSpace(uri)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "/"
	}
	if len(p) > 128 {
		p = p[:128]
	}
	return p
}

func ddosIsFloodErrorStatus(statusStr string) bool {
	switch statusStr {
	case "429", "499", "502", "503", "504":
		return true
	default:
		return false
	}
}

func ddosPruneReqBuckets(list []httpReqBucket, cutoff time.Time) []httpReqBucket {
	keep := 0
	for keep < len(list) && list[keep].ts.Before(cutoff) {
		keep++
	}
	if keep == 0 {
		return list
	}
	if keep >= len(list) {
		return list[:0]
	}
	return append(list[:0], list[keep:]...)
}

func ddosPruneExpiredReqWindow(m map[string][]httpReqBucket, cutoff time.Time) {
	for k, list := range m {
		pruned := ddosPruneReqBuckets(list, cutoff)
		if len(pruned) == 0 {
			delete(m, k)
		} else {
			m[k] = pruned
		}
	}
}

func ddosEvictReqWindowBatch(m map[string][]httpReqBucket, targetLen int) {
	if len(m) <= targetLen {
		return
	}
	type evictCand struct {
		key  string
		last time.Time
		hits int
	}
	cands := make([]evictCand, 0, len(m))
	for k, list := range m {
		var last time.Time
		hits := 0
		for _, b := range list {
			hits += b.hits
			last = b.ts
		}
		cands = append(cands, evictCand{key: k, last: last, hits: hits})
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].last.Equal(cands[j].last) {
			return cands[i].last.Before(cands[j].last)
		}
		if cands[i].hits != cands[j].hits {
			return cands[i].hits < cands[j].hits
		}
		return cands[i].key < cands[j].key
	})
	toEvict := len(m) - targetLen
	for i := 0; i < toEvict && i < len(cands); i++ {
		delete(m, cands[i].key)
	}
}

func ddosMergeReqBucketInto(dst *httpReqBucket, src httpReqBucket) {
	dst.hits += src.hits
	dst.status5xx += src.status5xx
	dst.status499 += src.status499
	if src.topPathN > dst.topPathN || (src.topPathN == dst.topPathN && dst.topPath == "") {
		dst.topPath = src.topPath
		dst.topPathN = src.topPathN
	}
	if len(src.sources) > 0 {
		dst.sources = ddosMergeSourceCounts(dst.sources, src.sources)
	}
}

func ddosMergeReqBuckets(existing, incoming []httpReqBucket, pruneBefore time.Time) []httpReqBucket {
	existing = ddosPruneReqBuckets(existing, pruneBefore)
	for _, b := range incoming {
		n := len(existing)
		if n == 0 || b.ts.After(existing[n-1].ts) {
			existing = append(existing, b)
			continue
		}
		if existing[n-1].ts.Equal(b.ts) {
			ddosMergeReqBucketInto(&existing[n-1], b)
			continue
		}
		idx := sort.Search(n, func(i int) bool { return !existing[i].ts.Before(b.ts) })
		if idx < n && existing[idx].ts.Equal(b.ts) {
			ddosMergeReqBucketInto(&existing[idx], b)
		} else {
			existing = append(existing, httpReqBucket{})
			copy(existing[idx+1:], existing[idx:])
			existing[idx] = b
		}
	}
	if len(existing) > maxWindowEventsPerIP {
		existing = existing[len(existing)-maxWindowEventsPerIP:]
	}
	return existing
}

func ddosMergeGlobalReqBuckets(existing, incoming []httpGlobalReqBucket, pruneBefore time.Time) []httpGlobalReqBucket {
	gKeep := 0
	for gKeep < len(existing) && existing[gKeep].ts.Before(pruneBefore) {
		gKeep++
	}
	if gKeep >= len(existing) {
		existing = existing[:0]
	} else if gKeep > 0 {
		existing = append(existing[:0], existing[gKeep:]...)
	}
	for _, b := range incoming {
		n := len(existing)
		if n == 0 || b.ts.After(existing[n-1].ts) {
			existing = append(existing, b)
			continue
		}
		if existing[n-1].ts.Equal(b.ts) {
			existing[n-1].hits += b.hits
			existing[n-1].errHits += b.errHits
			if b.uniqueIPs > existing[n-1].uniqueIPs {
				existing[n-1].uniqueIPs = b.uniqueIPs
			}
			continue
		}
		idx := sort.Search(n, func(i int) bool { return !existing[i].ts.Before(b.ts) })
		if idx < n && existing[idx].ts.Equal(b.ts) {
			existing[idx].hits += b.hits
			existing[idx].errHits += b.errHits
			if b.uniqueIPs > existing[idx].uniqueIPs {
				existing[idx].uniqueIPs = b.uniqueIPs
			}
		} else {
			existing = append(existing, httpGlobalReqBucket{})
			copy(existing[idx+1:], existing[idx:])
			existing[idx] = b
		}
	}
	if len(existing) > maxWindowEventsPerIP {
		existing = existing[len(existing)-maxWindowEventsPerIP:]
	}
	return existing
}

// AnalyzeAccessLogLines detects L7 HTTP/API floods (10s sliding window for timestamped logs,
// elapsed-poll-scaled window for untimestamped batches, per-IP and distributed), sequential &
// strided ID enumeration (path or query param), path traversal, HTTP 401/403 auth brute-force,
// Caddy JSON access logs, and high 200/206 bytes_sent across a bounded 5-minute sliding window
// (IPv6 aggregated by /64 while retaining concrete source IPs for containment).
func (c *DDOSLogsCollector) AnalyzeAccessLogLines(lines []string, now time.Time) []core.Signal {
	type idHit struct {
		prefix string
		id     int
	}
	type parsedFloodReq struct {
		winKey     string
		normIP     string
		topPath    string
		rawTS      time.Time
		hasTS      bool
		is5xx      bool
		is499      bool
		isFloodErr bool
	}

	var traversalHits []struct {
		winKey string
		normIP string
	}
	var traversalSuccessHits []struct {
		winKey string
		normIP string
	}
	batchBytes200ByIP := make(map[string]int64)
	batchBytesSources := make(map[string]map[string]int)
	batchSeqIDsByIP := make(map[string][]idHit)
	batchSeqSources := make(map[string]map[string]int)
	var httpFailHits []struct {
		winKey string
		normIP string
	}
	cdnMisconfigHits := make(map[string]int)

	c.mu.Lock()
	window := c.slidingWindow
	if window <= 0 {
		window = defaultSlidingWindow
	}
	httpFailThresh := c.httpFailThreshold
	if httpFailThresh <= 0 {
		httpFailThresh = defaultHTTPFailThreshold
	}
	pollInterval := c.interval
	lastPoll := c.lastAccessPollAt
	c.mu.Unlock()

	liveCutoff := now.Add(-window)
	futureCutoff := now.Add(time.Minute)
	floodCutoff := now.Add(-defaultHTTPFloodWindow)

	var floodReqs []parsedFloodReq
	liveTSCount := 0
	var minLiveTS, maxLiveTS time.Time

	for _, line := range lines {
		rawIP, headers, uri, statusStr, bytesSent, parsedTS, hasTS, ok := ddosParseAccessLogLineWithTS(line)
		if !ok {
			continue
		}
		normIP, addr, validIP := ddosNormalizeIP(rawIP)
		if !validIP {
			continue
		}
		isTraversal := isPathTraversalURI(uri)
		isHTTPFail := statusStr == "401" || statusStr == "403"

		fromForwarded := false
		if c.isTrustedProxyOrCDN(normIP) {
			realClientIP := c.ddosExtractRealClientIP(normIP, headers)
			if realClientIP != "" && !c.isTrustedProxyOrCDN(realClientIP) {
				if rNorm, rAddr, rOK := ddosNormalizeIP(realClientIP); rOK && !ddosIsDisallowedForwardedAddr(rAddr) {
					normIP = rNorm
					addr = rAddr
					fromForwarded = true
				}
			}
			if !fromForwarded {
				// Never attribute attacks to a CDN/trusted-proxy edge IP; record a
				// real-IP misconfiguration hint when suspicious traffic arrives via it.
				if isTraversal || isHTTPFail {
					cdnMisconfigHits[normIP]++
				}
				continue
			}
		}

		// Never exempt loopback/link-local/unspecified IPs extracted from forwarded headers as owner IPs.
		if c.guard != nil && (!fromForwarded || !ddosIsDisallowedForwardedAddr(addr)) && c.guard.IsOwnerIP(normIP) {
			continue
		}

		winKey := ddosWindowKey(normIP, addr)
		isV6Key := strings.ContainsRune(winKey, '/')
		if !addr.IsLoopback() {
			isLive := hasTS && !parsedTS.Before(liveCutoff) && !parsedTS.After(futureCutoff)
			if isLive {
				clamped := parsedTS
				if clamped.After(now) {
					clamped = now
				}
				if liveTSCount == 0 || clamped.Before(minLiveTS) {
					minLiveTS = clamped
				}
				if liveTSCount == 0 || clamped.After(maxLiveTS) {
					maxLiveTS = clamped
				}
				liveTSCount++
			}
			floodReqs = append(floodReqs, parsedFloodReq{
				winKey:     winKey,
				normIP:     normIP,
				topPath:    ddosNormalizeFloodPath(uri),
				rawTS:      parsedTS,
				hasTS:      isLive,
				is5xx:      strings.HasPrefix(statusStr, "5"),
				is499:      statusStr == "499",
				isFloodErr: ddosIsFloodErrorStatus(statusStr),
			})
		}
		if isTraversal {
			traversalHits = append(traversalHits, struct {
				winKey string
				normIP string
			}{winKey: winKey, normIP: normIP})
			if strings.HasPrefix(statusStr, "2") && statusStr != "204" && bytesSent > 0 {
				traversalSuccessHits = append(traversalSuccessHits, struct {
					winKey string
					normIP string
				}{winKey: winKey, normIP: normIP})
			}
		}
		if isHTTPFail {
			httpFailHits = append(httpFailHits, struct {
				winKey string
				normIP string
			}{winKey: winKey, normIP: normIP})
		}
		if statusStr == "200" || statusStr == "206" {
			batchBytes200ByIP[winKey] += bytesSent
			if isV6Key {
				batchBytesSources[winKey] = ddosAddCappedSourceCount(batchBytesSources[winKey], normIP, 1)
			}
			if prefix, id, hasID := ddosExtractNumericIDTarget(uri); hasID {
				batchSeqIDsByIP[winKey] = append(batchSeqIDsByIP[winKey], idHit{prefix: prefix, id: id})
				if isV6Key {
					batchSeqSources[winKey] = ddosAddCappedSourceCount(batchSeqSources[winKey], normIP, 1)
				}
			}
		}
	}

	useTimestamps := liveTSCount > 0 && (!maxLiveTS.Before(floodCutoff) || maxLiveTS.After(minLiveTS))
	effWindowSec := defaultHTTPFloodWindowSec
	if !useTimestamps && !lastPoll.IsZero() && now.After(lastPoll) {
		elapsed := now.Sub(lastPoll)
		if elapsed > defaultHTTPFloodWindow {
			maxScale := 30 * time.Second
			if 2*pollInterval > maxScale {
				maxScale = 2 * pollInterval
			}
			if elapsed > maxScale {
				elapsed = maxScale
			}
			if sec := int((elapsed + time.Second - 1) / time.Second); sec > effWindowSec {
				effWindowSec = sec
			}
		}
	}
	ipThresh := (defaultHTTPFloodIPHits*effWindowSec + defaultHTTPFloodWindowSec - 1) / defaultHTTPFloodWindowSec
	globalThresh := (defaultHTTPFloodGlobalHits*effWindowSec + defaultHTTPFloodWindowSec - 1) / defaultHTTPFloodWindowSec
	globalCritThresh := (defaultHTTPFloodGlobalCrit*effWindowSec + defaultHTTPFloodWindowSec - 1) / defaultHTTPFloodWindowSec

	type tsBucketAcc struct {
		hits      int
		status5xx int
		status499 int
		paths     map[string]int
		sources   map[string]int
	}
	type globalTSAcc struct {
		hits      int
		errHits   int
		uniqueSet map[string]struct{}
	}
	batchByIPTS := make(map[string]map[time.Time]*tsBucketAcc)
	batchTotalHitsByIP := make(map[string]int)
	batchGlobalByTS := make(map[time.Time]*globalTSAcc)

	nowSec := now.Truncate(time.Second)
	for _, req := range floodReqs {
		bTS := now
		if useTimestamps {
			if req.hasTS {
				ts := req.rawTS
				if ts.After(now) {
					ts = now
				}
				bTS = ts.Truncate(time.Second)
			} else {
				bTS = nowSec
			}
		}
		gAcc := batchGlobalByTS[bTS]
		if gAcc == nil {
			gAcc = &globalTSAcc{uniqueSet: make(map[string]struct{}, 8)}
			batchGlobalByTS[bTS] = gAcc
		}
		gAcc.hits++
		if req.isFloodErr {
			gAcc.errHits++
		}
		gAcc.uniqueSet[req.winKey] = struct{}{}

		byTS := batchByIPTS[req.winKey]
		if byTS == nil {
			byTS = make(map[time.Time]*tsBucketAcc, 4)
			batchByIPTS[req.winKey] = byTS
		}
		acc := byTS[bTS]
		if acc == nil {
			acc = &tsBucketAcc{}
			byTS[bTS] = acc
		}
		acc.hits++
		batchTotalHitsByIP[req.winKey]++
		if req.is5xx {
			acc.status5xx++
		}
		if req.is499 {
			acc.status499++
		}
		if acc.paths == nil {
			acc.paths = make(map[string]int, 4)
		}
		if _, exists := acc.paths[req.topPath]; exists || len(acc.paths) < maxHTTPFloodPathsPerIP {
			acc.paths[req.topPath]++
		}
		if strings.ContainsRune(req.winKey, '/') {
			acc.sources = ddosAddCappedSourceCount(acc.sources, req.normIP, 1)
		}
	}

	c.mu.Lock()
	if c.httpFailWindow == nil {
		c.httpFailWindow = make(map[string][]time.Time)
	}
	if c.httpFailSources == nil {
		c.httpFailSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpTraversalWindow == nil {
		c.httpTraversalWindow = make(map[string][]time.Time)
	}
	if c.httpTraversalSuccessWindow == nil {
		c.httpTraversalSuccessWindow = make(map[string][]time.Time)
	}
	if c.httpTraversalSources == nil {
		c.httpTraversalSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpSeqWindow == nil {
		c.httpSeqWindow = make(map[string][]timedSeqID)
	}
	if c.httpSeqSources == nil {
		c.httpSeqSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpBytesWindow == nil {
		c.httpBytesWindow = make(map[string][]timedBytes)
	}
	if c.httpBytesSources == nil {
		c.httpBytesSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpReqWindow == nil {
		c.httpReqWindow = make(map[string][]httpReqBucket)
	}
	cutoff := now.Add(-window)
	if !useTimestamps && (c.lastAccessPollAt.IsZero() || now.After(c.lastAccessPollAt)) {
		c.lastAccessPollAt = now
	}

	touchedTraversal := make(map[string]int)
	batchTraversalSrcs := make(map[string]map[string]int)
	for _, item := range traversalHits {
		touchedTraversal[item.winKey] = recordWindowTimestamp(c.httpTraversalWindow, item.winKey, now, cutoff)
		if strings.ContainsRune(item.winKey, '/') {
			batchTraversalSrcs[item.winKey] = ddosAddCappedSourceCount(batchTraversalSrcs[item.winKey], item.normIP, 1)
		}
	}
	traversalAggSources := make(map[string]map[string]int, len(batchTraversalSrcs))
	for winKey, counts := range batchTraversalSrcs {
		traversalAggSources[winKey] = ddosRecordWinSourceMap(c.httpTraversalSources, winKey, now, counts, cutoff)
	}
	touchedTraversalSuccess := make(map[string]int)
	for _, item := range traversalSuccessHits {
		touchedTraversalSuccess[item.winKey] = recordWindowTimestamp(c.httpTraversalSuccessWindow, item.winKey, now, cutoff)
	}
	for ip := range touchedTraversal {
		if _, ok := touchedTraversalSuccess[ip]; !ok {
			pruned := pruneTimestamps(c.httpTraversalSuccessWindow[ip], cutoff)
			if len(pruned) == 0 {
				delete(c.httpTraversalSuccessWindow, ip)
			} else {
				c.httpTraversalSuccessWindow[ip] = pruned
				touchedTraversalSuccess[ip] = len(pruned)
			}
		}
	}

	touchedHTTPFails := make(map[string]int)
	batchHTTPFailSrcs := make(map[string]map[string]int)
	for _, item := range httpFailHits {
		touchedHTTPFails[item.winKey] = recordWindowTimestamp(c.httpFailWindow, item.winKey, now, cutoff)
		if strings.ContainsRune(item.winKey, '/') {
			batchHTTPFailSrcs[item.winKey] = ddosAddCappedSourceCount(batchHTTPFailSrcs[item.winKey], item.normIP, 1)
		}
	}
	httpFailAggSources := make(map[string]map[string]int, len(batchHTTPFailSrcs))
	for winKey, counts := range batchHTTPFailSrcs {
		httpFailAggSources[winKey] = ddosRecordWinSourceMap(c.httpFailSources, winKey, now, counts, cutoff)
	}

	bytes200ByIP := make(map[string]int64, len(batchBytes200ByIP))
	bytesAggSources := make(map[string]map[string]int, len(batchBytesSources))
	for ip, deltaBytes := range batchBytes200ByIP {
		ddosPruneAndEvictBytesWindow(c.httpBytesWindow, ip, cutoff)
		list := c.httpBytesWindow[ip]
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep > 0 {
			list = append(list[:0], list[keep:]...)
		}
		if deltaBytes > 0 {
			list = append(list, timedBytes{ts: now, bytes: deltaBytes})
			if len(list) > maxWindowEventsPerIP {
				list = list[len(list)-maxWindowEventsPerIP:]
			}
		}
		c.httpBytesWindow[ip] = list
		var total int64
		for _, item := range list {
			total += item.bytes
		}
		bytes200ByIP[ip] = total
		if counts := batchBytesSources[ip]; len(counts) > 0 {
			bytesAggSources[ip] = ddosRecordWinSourceMap(c.httpBytesSources, ip, now, counts, cutoff)
		} else if strings.ContainsRune(ip, '/') {
			bytesAggSources[ip] = ddosAggregateWinSourceMap(c.httpBytesSources, ip, cutoff)
		}
	}

	type idWindowSummary struct {
		allDistinct   map[int]struct{}
		maxPrefixHits int
		topPrefix     string
	}
	seqIDsByIP := make(map[string]idWindowSummary, len(batchSeqIDsByIP))
	seqAggSources := make(map[string]map[string]int, len(batchSeqSources))
	for ip, newHits := range batchSeqIDsByIP {
		ddosPruneAndEvictSeqWindow(c.httpSeqWindow, ip, cutoff)
		list := c.httpSeqWindow[ip]
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep > 0 {
			list = append(list[:0], list[keep:]...)
		}
		for _, h := range newHits {
			list = append(list, timedSeqID{ts: now, id: h.id, prefix: h.prefix})
		}
		if len(list) > maxWindowEventsPerIP {
			list = list[len(list)-maxWindowEventsPerIP:]
		}
		c.httpSeqWindow[ip] = list
		distinct := make(map[int]struct{}, len(list))
		byPrefix := make(map[string]map[int]struct{})
		for _, item := range list {
			distinct[item.id] = struct{}{}
			if item.prefix != "" {
				if byPrefix[item.prefix] == nil {
					byPrefix[item.prefix] = make(map[int]struct{})
				}
				byPrefix[item.prefix][item.id] = struct{}{}
			}
		}
		maxPrefixHits := 0
		topPrefix := ""
		for pfx, pIDs := range byPrefix {
			if len(pIDs) > maxPrefixHits || (len(pIDs) == maxPrefixHits && pfx < topPrefix) {
				maxPrefixHits = len(pIDs)
				topPrefix = pfx
			}
		}
		seqIDsByIP[ip] = idWindowSummary{
			allDistinct:   distinct,
			maxPrefixHits: maxPrefixHits,
			topPrefix:     topPrefix,
		}
		if counts := batchSeqSources[ip]; len(counts) > 0 {
			seqAggSources[ip] = ddosRecordWinSourceMap(c.httpSeqSources, ip, now, counts, cutoff)
		}
	}

	type perIPFloodSummary struct {
		winKey    string
		hits      int
		status5xx int
		status499 int
		topPath   string
		windowSec int
		sources   map[string]int
	}
	type globalFloodSummary struct {
		totalHits int
		errHits   int
		uniqueIPs int
		windowSec int
		topIPs    []map[string]any
	}
	var perIPFloods []perIPFloodSummary
	var globalFlood *globalFloodSummary

	if len(floodReqs) > 0 {
		evalPruneCutoff := floodCutoff
		if useTimestamps {
			minEval := minLiveTS.Truncate(time.Second).Add(-defaultHTTPFloodWindow)
			if minEval.Before(evalPruneCutoff) {
				evalPruneCutoff = minEval
			}
			floodCutoff = nowSec.Add(-defaultHTTPFloodWindow)
		}

		// Build sorted incoming global buckets and merge into c.httpGlobalWindow.
		globalTSList := make([]time.Time, 0, len(batchGlobalByTS))
		for ts := range batchGlobalByTS {
			globalTSList = append(globalTSList, ts)
		}
		sort.Slice(globalTSList, func(i, j int) bool { return globalTSList[i].Before(globalTSList[j]) })
		incomingGlobal := make([]httpGlobalReqBucket, 0, len(globalTSList))
		for _, ts := range globalTSList {
			gAcc := batchGlobalByTS[ts]
			incomingGlobal = append(incomingGlobal, httpGlobalReqBucket{
				ts:        ts,
				hits:      gAcc.hits,
				errHits:   gAcc.errHits,
				uniqueIPs: len(gAcc.uniqueSet),
			})
		}
		c.httpGlobalWindow = ddosMergeGlobalReqBuckets(c.httpGlobalWindow, incomingGlobal, evalPruneCutoff)

		// Expired-first prune once per batch when approaching/exceeding map cap.
		if len(c.httpReqWindow)+len(batchByIPTS) > maxTrackedWindowIPs {
			ddosPruneExpiredReqWindow(c.httpReqWindow, evalPruneCutoff)
		}

		type batchKV struct {
			ip   string
			hits int
			byTS map[time.Time]*tsBucketAcc
		}
		batchList := make([]batchKV, 0, len(batchByIPTS))
		for ip, byTS := range batchByIPTS {
			batchList = append(batchList, batchKV{ip: ip, hits: batchTotalHitsByIP[ip], byTS: byTS})
		}
		// Under a massive botnet (>4096 distinct IPs in one poll), prioritize highest-volume IPs
		// so heavy hitters are never lost and map size stays strictly bounded.
		if len(batchList) > maxTrackedWindowIPs {
			sort.Slice(batchList, func(i, j int) bool {
				if batchList[i].hits != batchList[j].hits {
					return batchList[i].hits > batchList[j].hits
				}
				return batchList[i].ip < batchList[j].ip
			})
			batchList = batchList[:maxTrackedWindowIPs]
		}

		evictBatchTarget := maxTrackedWindowIPs - max(1, maxTrackedWindowIPs/8)
		for _, item := range batchList {
			ip := item.ip
			if _, exists := c.httpReqWindow[ip]; !exists && len(c.httpReqWindow) >= maxTrackedWindowIPs {
				ddosEvictReqWindowBatch(c.httpReqWindow, evictBatchTarget)
			}

			tsKeys := make([]time.Time, 0, len(item.byTS))
			for ts := range item.byTS {
				tsKeys = append(tsKeys, ts)
			}
			sort.Slice(tsKeys, func(i, j int) bool { return tsKeys[i].Before(tsKeys[j]) })
			incoming := make([]httpReqBucket, 0, len(tsKeys))
			for _, ts := range tsKeys {
				acc := item.byTS[ts]
				topPath := "/"
				topPathN := 0
				for p, cnt := range acc.paths {
					if cnt > topPathN || (cnt == topPathN && p < topPath) {
						topPath = p
						topPathN = cnt
					}
				}
				incoming = append(incoming, httpReqBucket{
					ts:        ts,
					hits:      acc.hits,
					status5xx: acc.status5xx,
					status499: acc.status499,
					topPath:   topPath,
					topPathN:  topPathN,
					sources:   acc.sources,
				})
			}

			list := ddosMergeReqBuckets(c.httpReqWindow[ip], incoming, evalPruneCutoff)
			c.httpReqWindow[ip] = list

			// Evaluate sliding 10-second peak window (or full single untimestamped window).
			winLen := defaultHTTPFloodWindow
			if !useTimestamps && effWindowSec > defaultHTTPFloodWindowSec {
				winLen = time.Duration(effWindowSec) * time.Second
			}
			bestHits := 0
			bestL, bestR := 0, -1
			left := 0
			wHits := 0
			for right := 0; right < len(list); right++ {
				wHits += list[right].hits
				winCut := list[right].ts.Add(-winLen)
				for left < right && !list[left].ts.After(winCut) {
					wHits -= list[left].hits
					left++
				}
				if wHits >= ipThresh && wHits > bestHits {
					bestHits = wHits
					bestL = left
					bestR = right
				}
			}
			if bestR >= bestL && bestHits >= ipThresh {
				total5xx := 0
				total499 := 0
				pathCounts := make(map[string]int, bestR-bestL+1)
				var winSources map[string]int
				for i := bestL; i <= bestR; i++ {
					b := list[i]
					total5xx += b.status5xx
					total499 += b.status499
					if b.topPath != "" {
						pathCounts[b.topPath] += b.topPathN
					}
					if len(b.sources) > 0 {
						winSources = ddosMergeSourceCounts(winSources, b.sources)
					}
				}
				winTopPath := "/"
				winTopPathN := 0
				for p, cnt := range pathCounts {
					if cnt > winTopPathN || (cnt == winTopPathN && p < winTopPath) {
						winTopPath = p
						winTopPathN = cnt
					}
				}
				perIPFloods = append(perIPFloods, perIPFloodSummary{
					winKey:    ip,
					hits:      bestHits,
					status5xx: total5xx,
					status499: total499,
					topPath:   winTopPath,
					windowSec: effWindowSec,
					sources:   winSources,
				})
			}
		}

		// Evaluate host-wide / distributed L7 DDoS over the 10-second sliding window.
		gWinLen := defaultHTTPFloodWindow
		if !useTimestamps && effWindowSec > defaultHTTPFloodWindowSec {
			gWinLen = time.Duration(effWindowSec) * time.Second
		}
		gBestHits := 0
		gBestErr := 0
		gBestMaxBatchUnique := 0
		var gBestEndTS time.Time
		gLeft := 0
		gHits := 0
		gErr := 0
		for gRight := 0; gRight < len(c.httpGlobalWindow); gRight++ {
			gb := c.httpGlobalWindow[gRight]
			gHits += gb.hits
			gErr += gb.errHits
			gCut := gb.ts.Add(-gWinLen)
			for gLeft < gRight && !c.httpGlobalWindow[gLeft].ts.After(gCut) {
				gHits -= c.httpGlobalWindow[gLeft].hits
				gErr -= c.httpGlobalWindow[gLeft].errHits
				gLeft++
			}
			qualifies := gHits >= globalCritThresh || (gHits >= globalThresh && gErr*100 >= gHits*defaultHTTPFloodErrorPct)
			if qualifies && gHits >= gBestHits {
				gBestHits = gHits
				gBestErr = gErr
				gBestEndTS = gb.ts
				maxU := 0
				for idx := gLeft; idx <= gRight; idx++ {
					if c.httpGlobalWindow[idx].uniqueIPs > maxU {
						maxU = c.httpGlobalWindow[idx].uniqueIPs
					}
				}
				gBestMaxBatchUnique = maxU
			}
		}

		if gBestHits >= globalThresh {
			type ipHitRank struct {
				ip   string
				hits int
			}
			gStartCut := gBestEndTS.Add(-gWinLen)
			ranked := make([]ipHitRank, 0, len(c.httpReqWindow))
			for ip, list := range c.httpReqWindow {
				sum := 0
				for _, b := range list {
					if b.ts.After(gStartCut) && !b.ts.After(gBestEndTS) {
						sum += b.hits
					}
				}
				if sum > 0 {
					ranked = append(ranked, ipHitRank{ip: ip, hits: sum})
				}
			}
			uniqueIPs := len(ranked)
			if gBestMaxBatchUnique > uniqueIPs {
				uniqueIPs = gBestMaxBatchUnique
			}
			if uniqueIPs >= defaultHTTPFloodGlobalIPs {
				sort.Slice(ranked, func(i, j int) bool {
					if ranked[i].hits != ranked[j].hits {
						return ranked[i].hits > ranked[j].hits
					}
					return ranked[i].ip < ranked[j].ip
				})
				if len(ranked) > 5 {
					ranked = ranked[:5]
				}
				topIPs := make([]map[string]any, 0, len(ranked))
				for _, r := range ranked {
					topIPs = append(topIPs, map[string]any{
						"ip":   r.ip,
						"hits": r.hits,
					})
				}
				globalFlood = &globalFloodSummary{
					totalHits: gBestHits,
					errHits:   gBestErr,
					uniqueIPs: uniqueIPs,
					windowSec: effWindowSec,
					topIPs:    topIPs,
				}
			}
		}

		// Final expiry prune to floodCutoff so idle/old buckets never linger past 10s.
		ddosPruneExpiredReqWindow(c.httpReqWindow, floodCutoff)
		c.httpGlobalWindow = ddosMergeGlobalReqBuckets(c.httpGlobalWindow, nil, floodCutoff)
	}
	c.mu.Unlock()

	var signals []core.Signal
	sort.Slice(perIPFloods, func(i, j int) bool { return perIPFloods[i].winKey < perIPFloods[j].winKey })
	for _, pf := range perIPFloods {
		raw := map[string]any{
			"rps":        round2(float64(pf.hits) / float64(pf.windowSec)),
			"hits":       pf.hits,
			"window_sec": pf.windowSec,
			"status_5xx": pf.status5xx,
			"status_499": pf.status499,
			"top_path":   pf.topPath,
		}
		reportIP := ddosPopulateIPRawData(raw, pf.winKey, pf.sources)
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("http_flood:%s:%s", c.nodeID, pf.winKey),
			Title:          fmt.Sprintf("L7 HTTP flood from %s (%d req/%ds)", reportIP, pf.hits, pf.windowSec),
			Severity:       core.SeverityHigh,
			ForceImmediate: true,
			RawData:        raw,
			TS:             now,
		})
	}
	if globalFlood != nil {
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("http_flood:%s:global", c.nodeID),
			Title:          fmt.Sprintf("Distributed L7 HTTP flood on %s (%d req/%ds, %d IPs)", c.nodeID, globalFlood.totalHits, globalFlood.windowSec, globalFlood.uniqueIPs),
			Severity:       core.SeverityCritical,
			ForceImmediate: true,
			RawData: map[string]any{
				"total_hits": globalFlood.totalHits,
				"unique_ips": globalFlood.uniqueIPs,
				"error_pct":  round2(float64(globalFlood.errHits) * 100.0 / float64(globalFlood.totalHits)),
				"top_ips":    globalFlood.topIPs,
				"window_sec": globalFlood.windowSec,
			},
			TS: now,
		})
	}
	for winKey, cnt := range touchedTraversal {
		successHits := touchedTraversalSuccess[winKey]
		sev := core.SeverityInfo
		switch {
		case successHits > 0:
			sev = core.SeverityHigh
		case cnt >= 50:
			sev = core.SeverityHigh
		case cnt >= 10:
			sev = core.SeverityWarn
		}
		raw := map[string]any{
			"hits":         cnt,
			"success_hits": successHits,
			"window_sec":   int(window.Seconds()),
		}
		reportIP := ddosPopulateIPRawData(raw, winKey, traversalAggSources[winKey])
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("path_traversal:%s:%s", c.nodeID, winKey),
			Title:          fmt.Sprintf("Path traversal attempts from %s (%d hits)", reportIP, cnt),
			Severity:       sev,
			ForceImmediate: successHits > 0,
			RawData:        raw,
			TS:             now,
		})
	}
	for winKey, cnt := range touchedHTTPFails {
		if cnt < httpFailThresh {
			continue
		}
		sev := core.SeverityWarn
		if cnt >= httpFailThresh*3 {
			sev = core.SeverityHigh
		}
		raw := map[string]any{
			"failures":   cnt,
			"window_sec": int(window.Seconds()),
		}
		reportIP := ddosPopulateIPRawData(raw, winKey, httpFailAggSources[winKey])
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("http_brute:%s:%s", c.nodeID, winKey),
			Title:       fmt.Sprintf("HTTP auth brute-force from %s (%d 401/403 responses)", reportIP, cnt),
			Severity:    sev,
			RawData:     raw,
			TS:          now,
		})
	}
	for winKey, sum := range seqIDsByIP {
		seqMatch := len(sum.allDistinct) >= ddosIDPrefixSweepMin && hasSequentialRun(sum.allDistinct, 8)
		prefixSweepMatch := sum.maxPrefixHits >= ddosIDPrefixSweepMin
		if seqMatch || prefixSweepMatch {
			raw := map[string]any{
				"distinct_ids": len(sum.allDistinct),
				"bytes_200":    bytes200ByIP[winKey],
			}
			if sum.topPrefix != "" {
				raw["prefix"] = sum.topPrefix
				raw["prefix_distinct_ids"] = sum.maxPrefixHits
			}
			reportIP := ddosPopulateIPRawData(raw, winKey, seqAggSources[winKey])
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("id_enum:%s:%s", c.nodeID, winKey),
				Title:       fmt.Sprintf("ID enumeration from %s (%d distinct IDs)", reportIP, len(sum.allDistinct)),
				Severity:    core.SeverityHigh,
				RawData:     raw,
				TS:          now,
			})
		}
	}
	for winKey, totalBytes := range bytes200ByIP {
		if totalBytes >= 100<<20 { // >= 100 MB within 5-minute sliding window
			raw := map[string]any{"bytes_200": totalBytes, "window_sec": int(window.Seconds())}
			reportIP := ddosPopulateIPRawData(raw, winKey, bytesAggSources[winKey])
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("high_egress:%s:%s", c.nodeID, winKey),
				Title:       fmt.Sprintf("High 200/206 egress to %s (%.1f MB)", reportIP, float64(totalBytes)/(1<<20)),
				Severity:    core.SeverityWarn,
				RawData:     raw,
				TS:          now,
			})
		}
	}
	if len(cdnMisconfigHits) > 0 {
		topIP := ""
		topCnt := 0
		totalHits := 0
		for ip, cnt := range cdnMisconfigHits {
			totalHits += cnt
			if cnt > topCnt || (cnt == topCnt && ip < topIP) {
				topIP = ip
				topCnt = cnt
			}
		}
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("cdn_realip_misconfig:%s", c.nodeID),
			Title:       fmt.Sprintf("Web access logs attribute traffic to CDN/proxy edge IP %s (%d suspicious hits) — configure real-IP headers", topIP, totalHits),
			Severity:    core.SeverityWarn,
			RawData: map[string]any{
				"cdn_ip": topIP,
				"hits":   totalHits,
				"hint":   "configure nginx set_real_ip_from/real_ip_header (e.g. CF-Connecting-IP) or Caddy trusted_proxies",
			},
			TS: now,
		})
	}
	return signals
}

func hasSequentialRun(ids map[int]struct{}, minRun int) bool {
	if len(ids) < minRun {
		return false
	}
	sorted := make([]int, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Ints(sorted)
	run := 1
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1]+1 {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}
