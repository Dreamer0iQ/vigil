// Package policy implements secret redaction, anti-lockout guardrails,
// owner SSH fingerprint whitelisting, and reversible action journaling.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// SecretFinding describes a single redacted secret without exposing its raw value.
type SecretFinding struct {
	Class   string  `json:"class"`
	Hash8   string  `json:"hash8"`
	Offset  int     `json:"offset"`
	Length  int     `json:"length"`
	Entropy float64 `json:"entropy,omitempty"`
}

type secretPattern struct {
	class string
	re    *regexp.Regexp
}

// Redactor detects and replaces sensitive tokens with [REDACTED:<class>:<hash8>].
type Redactor struct {
	patterns         []secretPattern
	entropyThreshold float64
	minEntropyLen    int
}

var (
	// Matches complete PEM private key blocks across multiple lines.
	rePEMBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// Matches truncated PEM private key blocks missing their closing -----END marker.
	rePEMTruncated = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?:\\r|\\n|\r|\n)+(?:(?:(?:Proc-Type|DEK-Info):[^\r\n"]+|(?:\.\.\.)?\[truncated\]|[ \t]*[A-Za-z0-9+/=]+[ \t]*)(?:(?:\\r|\\n|\r|\n)+|$))*(?:(?:\.\.\.)?\[truncated\]|[ \t]*[A-Za-z0-9+/=]{8,}[ \t]*)?|[ \t]+[A-Za-z0-9+/=]{8,})?`)

	// Matches DSN URLs with user:password@host or password-only :password@host (e.g. redis://:pass@host).
	reDSN = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]*):([^/\s@]+)@([^\s"'` + "`" + `<>]+)`)

	// Matches OpenAI / Anthropic / DeepSeek style keys.
	reOpenAI = regexp.MustCompile(`\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{20,}\b`)

	// Matches GitHub classic & fine-grained PATs and OAuth tokens.
	reGitHub = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)

	// Matches AWS access key IDs.
	reAWS = regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`)

	// Matches Telegram bot tokens (<bot_id>:<secret>).
	reTelegram = regexp.MustCompile(`\b\d{7,12}:[A-Za-z0-9_-]{32,40}\b`)

	// Matches JWTs (header.payload.signature).
	reJWT = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)

	// Matches Authorization: Bearer|Basic|Token|ApiKey|Api-Key <credentials> headers,
	// including JSON/YAML-quoted forms such as {"Authorization": "Token <token>"}.
	reBearer = regexp.MustCompile(`(?i)\b(Authorization\\?["']?\s*:\s*\\?["']?(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)([^\s"';,}{\\]{4,})`)

	// Matches unquoted HTTP Cookie and Set-Cookie headers (JSON-quoted forms are handled by reKVSecret).
	reCookieHeader = regexp.MustCompile(`(?im)(^|[ \t])((?:Set-)?Cookie[ \t]*:[ \t]*)([^\r\n"']{4,})`)

	// Matches common key/value secret assignment prefixes for sensitive keys,
	// including JSON-quoted keys ({"password": "..."}, {"Token": "..."}, {"ApiKey": "..."}),
	// escaped JSON (\"password\":\"...\"), cookie/csrf headers, and prefixed env vars such as
	// POSTGRES_PASSWORD, JWT_SECRET, STRIPE_API_KEY, VIGIL_AUTH_TOKEN.
	// Value parsing (quoted with spaces/escapes, escaped JSON, or unquoted >= 8 chars) is
	// performed linearly in scanKVSecretValue with zero regex backtracking.
	reKVSecret = regexp.MustCompile(`(?i)\b([A-Za-z0-9_-]*(?:api[_-]?(?:key|secret)|secret|token|password|passwd|db[_-]?pass(?:word)?|pgpassword|redis[_-]?pass(?:word)?|auth[_-]?token|private[_-]?key|client[_-]?secret|access[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|hmac[_-]?key|webhook[_-]?key|set[_-]?cookie|cookie|csrf(?:[_-]?token)?|xsrf(?:[_-]?token)?|session[_-]?(?:id|token|key|secret)))\b((?:\\?["'])?\s*[:=]\s*)`)

	// Matches space-separated secret CLI flags (e.g. --password <val>, --token <val>, --api-key <val>).
	reCLISecretFlag = regexp.MustCompile(`(?i)(^|[\s"'` + "`" + `])(--(?:[a-z0-9_-]*-)?(?:password|passwd|api[_-]?key|auth[_-]?token|access[_-]?key|client[_-]?secret|private[_-]?key|token|secret))([ \t]+)`)

	// Matches 64-character (256-bit) pure-hex values in KV assignments (env, YAML, JSON, escaped JSON),
	// filtered by isSafeHexHashKey to avoid redacting SHA256 fingerprints, digests, or hashes.
	reKVHex256 = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]+)((?:\\?["'])?\s*[:=]\s*(?:\\?["'])?)([0-9a-fA-F]{64})\b((?:\\?["'])?)`)

	// Matches standalone high-entropy base64/hex-like candidate tokens (aligned with minEntropyLen=24)
	// without \b stripping trailing '=' / '==' base64 padding.
	reGenericCandidate = regexp.MustCompile(`[A-Za-z0-9+/_-]{22,}(?:={1,2}|[A-Za-z0-9+/_-]{2,})`)

	// Matches values that look like pure hex or path-like hashes to reduce noise on known safe words.
	rePlaceholder = regexp.MustCompile(`^\[REDACTED:[a-z0-9_]+:[0-9a-f]{8}\]$`)
)

var defaultRedactor = NewRedactor()

// NewRedactor creates a Redactor with default regex rules and Shannon entropy detection.
func NewRedactor() *Redactor {
	return &Redactor{
		patterns: []secretPattern{
			{class: "pem_key", re: rePEMBlock},
			{class: "pem_key", re: rePEMTruncated},
			{class: "openai_key", re: reOpenAI},
			{class: "github_token", re: reGitHub},
			{class: "aws_key", re: reAWS},
			{class: "telegram_token", re: reTelegram},
			{class: "jwt", re: reJWT},
		},
		entropyThreshold: 4.1,
		minEntropyLen:    24,
	}
}

// Redact replaces secrets in text using the default Redactor.
func Redact(text string) (string, []SecretFinding) {
	return defaultRedactor.Redact(text)
}

// RedactMapValue redacts a structured map field value using key context so
// secret-named fields (e.g. password, token, api_key) are always redacted.
func RedactMapValue(key, value string) (string, []SecretFinding) {
	if value == "" || rePlaceholder.MatchString(strings.TrimSpace(value)) {
		return value, nil
	}
	if key != "" && reKVSecret.MatchString(key+"=") {
		repl, h := formatRedaction("kv_secret", value)
		return repl, []SecretFinding{{
			Class:   "kv_secret",
			Hash8:   h,
			Offset:  0,
			Length:  len(value),
			Entropy: round2(ShannonEntropy(value)),
		}}
	}
	return defaultRedactor.Redact(value)
}

// SecretHash8 returns the first 8 lowercase hex chars of SHA-256(secret).
func SecretHash8(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:8]
}

// ShannonEntropy computes the Shannon entropy in bits per character.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func formatRedaction(class, raw string) (string, string) {
	h := SecretHash8(raw)
	return "[REDACTED:" + class + ":" + h + "]", h
}

// Redact scans text with regex detectors and Shannon entropy heuristics,
// replacing matches with [REDACTED:<class>:<hash8>].
func (r *Redactor) Redact(text string) (string, []SecretFinding) {
	if text == "" {
		return text, nil
	}
	var findings []SecretFinding
	out := text

	// 1. Structured regex patterns (ordered from multi-line/most specific).
	for _, p := range r.patterns {
		out = p.re.ReplaceAllStringFunc(out, func(match string) string {
			if rePlaceholder.MatchString(match) {
				return match
			}
			repl, h := formatRedaction(p.class, match)
			findings = append(findings, SecretFinding{
				Class:   p.class,
				Hash8:   h,
				Offset:  strings.Index(text, match),
				Length:  len(match),
				Entropy: round2(ShannonEntropy(match)),
			})
			return repl
		})
	}

	// 2. DSN URLs: mask only password portion so host/db remain debuggable.
	out = reDSN.ReplaceAllStringFunc(out, func(match string) string {
		if strings.Contains(match, "[REDACTED:") {
			return match
		}
		sub := reDSN.FindStringSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		pass := sub[3]
		if decoded, err := url.PathUnescape(pass); err == nil && decoded != "" {
			pass = decoded
		}
		repl, h := formatRedaction("dsn_password", sub[3])
		findings = append(findings, SecretFinding{
			Class:   "dsn_password",
			Hash8:   h,
			Offset:  strings.Index(text, sub[3]),
			Length:  len(pass),
			Entropy: round2(ShannonEntropy(pass)),
		})
		return sub[1] + sub[2] + ":" + repl + "@" + sub[4]
	})

	// 2b. Authorization: Bearer / Basic / Token / ApiKey <credentials> headers.
	out = reBearer.ReplaceAllStringFunc(out, func(match string) string {
		sub := reBearer.FindStringSubmatch(match)
		if len(sub) < 3 {
			return match
		}
		tok := sub[2]
		if strings.HasPrefix(tok, "[REDACTED:") {
			return match
		}
		lowerPrefix := strings.ToLower(sub[1])
		class := "bearer_token"
		switch {
		case strings.Contains(lowerPrefix, "basic"):
			class = "basic_auth"
		case strings.Contains(lowerPrefix, "apikey") || strings.Contains(lowerPrefix, "api-key"):
			class = "api_key"
		case strings.Contains(lowerPrefix, "token"):
			class = "auth_token"
		}
		repl, h := formatRedaction(class, tok)
		findings = append(findings, SecretFinding{
			Class:   class,
			Hash8:   h,
			Offset:  strings.Index(text, tok),
			Length:  len(tok),
			Entropy: round2(ShannonEntropy(tok)),
		})
		return sub[1] + repl
	})

	// 2c. Unquoted HTTP Cookie / Set-Cookie headers.
	if matches := reCookieHeader.FindAllStringSubmatchIndex(out, -1); len(matches) > 0 {
		var sb strings.Builder
		last := 0
		for _, loc := range matches {
			mStart, mEnd := loc[0], loc[1]
			if mStart < last {
				continue
			}
			vStart, vEnd := loc[6], loc[7]
			val := strings.TrimSpace(out[vStart:vEnd])
			if val == "" || strings.HasPrefix(val, "[REDACTED:") {
				continue
			}
			repl, h := formatRedaction("cookie", val)
			findings = append(findings, SecretFinding{
				Class:   "cookie",
				Hash8:   h,
				Offset:  strings.Index(text, val),
				Length:  len(val),
				Entropy: round2(ShannonEntropy(val)),
			})
			sb.WriteString(out[last:vStart])
			sb.WriteString(repl)
			last = mEnd
		}
		if last > 0 {
			sb.WriteString(out[last:])
			out = sb.String()
		}
	}

	// 2d. Space-separated secret CLI flags (--password <val>, --token <val>, --api-key <val>, etc.).
	if matches := reCLISecretFlag.FindAllStringSubmatchIndex(out, -1); len(matches) > 0 {
		var sb strings.Builder
		last := 0
		const redPrefix = "[REDACTED:"
		for _, loc := range matches {
			mStart, prefixEnd := loc[0], loc[1]
			if mStart < last {
				continue
			}
			oStart, oEnd, vStart, vEnd, qStart, qEnd, matched := scanKVSecretValueWithMin(out, prefixEnd, 4)
			if !matched {
				continue
			}
			val := out[vStart:vEnd]
			if len(val) < 4 || strings.TrimSpace(val) == "" || strings.HasPrefix(val, redPrefix) {
				continue
			}
			// Do not redact another CLI flag immediately following an empty flag (e.g. `--password --help`).
			if oStart == oEnd && strings.HasPrefix(val, "-") {
				continue
			}
			repl, h := formatRedaction("cli_secret", val)
			findings = append(findings, SecretFinding{
				Class:   "cli_secret",
				Hash8:   h,
				Offset:  strings.Index(text, val),
				Length:  len(val),
				Entropy: round2(ShannonEntropy(val)),
			})
			sb.WriteString(out[last:oEnd])
			sb.WriteString(repl)
			sb.WriteString(out[qStart:qEnd])
			last = qEnd
		}
		if last > 0 {
			sb.WriteString(out[last:])
			out = sb.String()
		}
	}

	// 3. Key-value secret assignments (key name explicitly indicates sensitivity).
	if matches := reKVSecret.FindAllStringSubmatchIndex(out, -1); len(matches) > 0 {
		var sb strings.Builder
		last := 0
		const redPrefix = "[REDACTED:"
		for _, loc := range matches {
			mStart, prefixEnd := loc[0], loc[1]
			if mStart < last {
				continue
			}
			// Skip matches occurring inside an existing [REDACTED:<class>:<hash8>] placeholder.
			if mStart >= len(redPrefix) && out[mStart-len(redPrefix):mStart] == redPrefix {
				continue
			}
			kStart, kEnd := loc[2], loc[3]
			sStart, sEnd := loc[4], loc[5]
			oStart, oEnd, vStart, vEnd, qStart, qEnd, matched := scanKVSecretValue(out, prefixEnd)
			if !matched {
				continue
			}
			val := out[vStart:vEnd]
			if len(val) < 8 || strings.TrimSpace(val) == "" {
				continue
			}
			if strings.HasPrefix(val, redPrefix) {
				continue
			}
			ent := ShannonEntropy(val)
			if ent < 2.0 && len(val) < 12 {
				continue
			}
			repl, h := formatRedaction("kv_secret", val)
			findings = append(findings, SecretFinding{
				Class:   "kv_secret",
				Hash8:   h,
				Offset:  strings.Index(text, val),
				Length:  len(val),
				Entropy: round2(ent),
			})
			sb.WriteString(out[last:mStart])
			sb.WriteString(out[kStart:kEnd])
			sb.WriteString(out[sStart:sEnd])
			sb.WriteString(out[oStart:oEnd])
			sb.WriteString(repl)
			sb.WriteString(out[qStart:qEnd])
			last = qEnd
		}
		if last > 0 {
			sb.WriteString(out[last:])
			out = sb.String()
		}
	}

	// 3b. Pure-hex 256-bit (64-char) secrets in KV context, excluding safe hash/digest/fingerprint keys.
	if matches := reKVHex256.FindAllStringSubmatchIndex(out, -1); len(matches) > 0 {
		var sb strings.Builder
		last := 0
		const redPrefix = "[REDACTED:"
		for _, loc := range matches {
			mStart, mEnd := loc[0], loc[1]
			if mStart >= len(redPrefix) && out[mStart-len(redPrefix):mStart] == redPrefix {
				continue
			}
			kStart, kEnd := loc[2], loc[3]
			sStart, sEnd := loc[4], loc[5]
			vStart, vEnd := loc[6], loc[7]
			qStart, qEnd := loc[8], loc[9]
			key := out[kStart:kEnd]
			val := out[vStart:vEnd]
			if isSafeHexHashKey(key) {
				continue
			}
			ent := ShannonEntropy(val)
			if !isHighEntropyHex(val, ent) {
				continue
			}
			repl, h := formatRedaction("hex_secret", val)
			findings = append(findings, SecretFinding{
				Class:   "hex_secret",
				Hash8:   h,
				Offset:  strings.Index(text, val),
				Length:  len(val),
				Entropy: round2(ent),
			})
			sb.WriteString(out[last:mStart])
			sb.WriteString(key)
			sb.WriteString(out[sStart:sEnd])
			sb.WriteString(repl)
			sb.WriteString(out[qStart:qEnd])
			last = mEnd
		}
		if last > 0 {
			sb.WriteString(out[last:])
			out = sb.String()
		}
	}

	// 4. High-entropy standalone tokens (redacts base64 keys with slashes/padding while avoiding filesystem paths).
	if matches := reGenericCandidate.FindAllStringIndex(out, -1); len(matches) > 0 {
		var sb strings.Builder
		last := 0
		for _, loc := range matches {
			mStart, mEnd := loc[0], loc[1]
			match := out[mStart:mEnd]
			// If trailing '=' is an assignment delimiter (e.g. SomeLongKey=value or SomeLongKey="val")
			// rather than base64 padding, trim the '=' back out of the candidate.
			if strings.HasSuffix(match, "=") && mEnd < len(out) {
				next := out[mEnd]
				isAssignQuote := (next == '"' || next == '\'') && (mStart == 0 || out[mStart-1] != next)
				if isBase64BodyChar(next) || next == '=' || isAssignQuote {
					trimmed := strings.TrimRight(match, "=")
					mEnd = mStart + len(trimmed)
					match = trimmed
				}
			}
			if strings.HasPrefix(match, "[REDACTED:") || len(match) < r.minEntropyLen {
				continue
			}
			// Skip if match occurs inside an existing [REDACTED:...] placeholder.
			if mStart > 0 && out[mStart-1] == ':' && strings.Contains(out[max(0, mStart-24):mStart], "[REDACTED:") {
				continue
			}
			// Preserve public OpenSSH SHA256:<base64> key fingerprints (bounded 16..64 chars, never bearer tokens).
			if mStart >= 7 && out[mStart-7:mStart] == "SHA256:" && len(match) >= 16 && len(match) <= 64 {
				isEndBoundary := mEnd == len(out) || !isBase64BodyChar(out[mEnd])
				if isEndBoundary {
					continue
				}
			}
			if looksLikeFilesystemPath(out, mStart, match) {
				continue
			}
			if !hasMixedClasses(match) {
				continue
			}
			ent := ShannonEntropy(match)
			if ent < r.entropyThreshold {
				continue
			}
			repl, h := formatRedaction("high_entropy", match)
			findings = append(findings, SecretFinding{
				Class:   "high_entropy",
				Hash8:   h,
				Offset:  strings.Index(text, match),
				Length:  len(match),
				Entropy: round2(ent),
			})
			sb.WriteString(out[last:mStart])
			sb.WriteString(repl)
			last = mEnd
		}
		if last > 0 {
			sb.WriteString(out[last:])
			out = sb.String()
		}
	}

	return out, findings
}

// scanKVSecretValue parses the value immediately following a reKVSecret key+separator match.
// It supports escaped JSON quotes (\"...\" and \'...\'), plain double/single quotes with spaces
// and backslash escapes ("..." and '...') of arbitrary length (including >4096 bytes), unclosed
// truncated quoted values up to newline/EOF, and unquoted values >= 8 chars, all in strict O(n)
// linear time with zero regex backtracking.
func scanKVSecretValue(s string, pos int) (openStart, openEnd, valStart, valEnd, closeStart, closeEnd int, ok bool) {
	return scanKVSecretValueWithMin(s, pos, 8)
}

func scanKVSecretValueWithMin(s string, pos, minLen int) (openStart, openEnd, valStart, valEnd, closeStart, closeEnd int, ok bool) {
	if pos >= len(s) {
		return 0, 0, 0, 0, 0, 0, false
	}

	// 1. Escaped-quote delimited values (e.g. escaped JSON \"password\":\"my secret \\\"pass\\\"\").
	if pos+1 < len(s) && s[pos] == '\\' && (s[pos+1] == '"' || s[pos+1] == '\'') {
		q := s[pos+1]
		oEnd := pos + 2
		i := oEnd
		for i < len(s) {
			c := s[i]
			if c == '\r' || c == '\n' || c == q {
				break
			}
			if c == '\\' {
				k := 0
				for i+k < len(s) && s[i+k] == '\\' {
					k++
				}
				if i+k < len(s) && s[i+k] == q {
					switch k % 4 {
					case 1:
						// Closing delimiter: 1 backslash (\" ) or 4n+1 backslashes (escaped \\ + closing \").
						vEnd := i + k - 1
						return pos, oEnd, oEnd, vEnd, vEnd, i + k + 1, true
					case 3:
						// Escaped inner quote inside double-encoded JSON (e.g. \\\" or \\\\\\\").
						i += k + 1
						continue
					default:
						// Even backslashes followed by raw quote terminates outer string (unclosed inner value).
						return finalizeUnclosedQuotedKVSecretValue(s, pos, oEnd, i+k, minLen)
					}
				}
				i += k
				if i < len(s) && s[i] != '\r' && s[i] != '\n' && s[i] != q {
					i++
				}
				continue
			}
			i++
		}
		return finalizeUnclosedQuotedKVSecretValue(s, pos, oEnd, i, minLen)
	}

	// 2. Plain double- or single-quoted values (e.g. password="my secret \"pass\" phrase").
	if s[pos] == '"' || s[pos] == '\'' {
		q := s[pos]
		oEnd := pos + 1
		i := oEnd
		for i < len(s) {
			c := s[i]
			if c == '\r' || c == '\n' {
				break
			}
			if c == '\\' {
				if i+1 < len(s) && s[i+1] != '\r' && s[i+1] != '\n' {
					i += 2
					continue
				}
				i++
				break
			}
			if c == q {
				return pos, oEnd, oEnd, i, i, i + 1, true
			}
			i++
		}
		return finalizeUnclosedQuotedKVSecretValue(s, pos, oEnd, i, minLen)
	}

	// 3. Unquoted value.
	return scanUnquotedKVSecretValue(s, pos, pos, minLen)
}

func finalizeUnclosedQuotedKVSecretValue(s string, openStart, valStart, end, minLen int) (int, int, int, int, int, int, bool) {
	if end > len(s) {
		end = len(s)
	}
	for end > valStart && end < len(s) && !utf8.RuneStart(s[end]) {
		end--
	}
	if end-valStart < minLen {
		return 0, 0, 0, 0, 0, 0, false
	}
	return openStart, valStart, valStart, end, end, end, true
}

func scanUnquotedKVSecretValue(s string, openStart, valStart, minLen int) (int, int, int, int, int, int, bool) {
	i := valStart
	for i < len(s) && !isUnquotedKVStop(s[i]) {
		i++
	}
	if i-valStart < minLen {
		return 0, 0, 0, 0, 0, 0, false
	}
	return openStart, valStart, valStart, i, i, i, true
}

func isUnquotedKVStop(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\v', '\f', '"', '\'', ',', ';', '}', '{', ']', '\\':
		return true
	default:
		return false
	}
}

func isBase64BodyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '_' || c == '-'
}

var commonPathPrefixes = []string{
	"var/", "etc/", "usr/", "opt/", "home/", "root/", "tmp/",
	"proc/", "sys/", "dev/", "srv/", "bin/", "sbin/", "lib/",
	"lib64/", "boot/", "run/", "mnt/", "media/",
	"internal/", "cmd/", "pkg/", "src/", "node_modules/",
}

// looksLikeFilesystemPath distinguishes real filesystem paths (leading /, ./, ../, or common
// directory prefixes) from high-entropy base64 tokens that naturally contain '/' characters.
func looksLikeFilesystemPath(full string, start int, match string) bool {
	if strings.HasPrefix(match, "/") || strings.HasPrefix(match, "./") || strings.HasPrefix(match, "../") {
		return true
	}
	// Check immediate preceding characters in full text (since \b in regex matches right after '/' or './').
	if start > 0 && full[start-1] == '/' {
		// Preceded by '/' — filesystem path (e.g., "/var/...", "./foo/...", "../bar/..."),
		// unless it's part of a URL query/assignment without another slash? A path always has '/'.
		if strings.Contains(match, "/") {
			return true
		}
		// Single segment immediately after "/var/..." or similar: check if preceded by "./" or "/" after whitespace/delimiter.
		if start == 1 || full[start-2] == '.' || full[start-2] == ' ' || full[start-2] == '\t' || full[start-2] == '\n' || full[start-2] == '"' || full[start-2] == '\'' {
			return true
		}
	}
	if strings.Contains(match, "/") {
		lower := strings.ToLower(match)
		for _, pfx := range commonPathPrefixes {
			if strings.HasPrefix(lower, pfx) {
				return true
			}
		}
	}
	return false
}

func hasMixedClasses(s string) bool {
	var lower, upper, digit, sym bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			sym = true
		}
	}
	classes := 0
	if lower {
		classes++
	}
	if upper {
		classes++
	}
	if digit {
		classes++
	}
	if sym {
		classes++
	}
	return classes >= 3
}

func isSafeHexHashKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return true
	}
	tokens := strings.FieldsFunc(k, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	for _, tok := range tokens {
		switch tok {
		case "sha256", "sha512", "sha1", "md5", "sha",
			"hash", "prevhash", "lasthash", "digest", "checksum", "sum", "sha256sum",
			"fingerprint", "fp", "pubkey", "publickey",
			"commit", "revision", "rev", "tree", "blob", "parent",
			"container", "image", "layer", "etag",
			"signature", "sig", "nonce", "trace", "span", "txid", "block", "id":
			return true
		}
	}
	return false
}

func isHighEntropyHex(val string, entropy float64) bool {
	if entropy < 3.2 {
		return false
	}
	var hasDigit, hasAlpha bool
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hasAlpha = true
		}
	}
	return hasDigit && hasAlpha
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
