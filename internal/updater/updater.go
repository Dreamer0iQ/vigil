// Package updater checks GitHub Releases for newer vigil builds, verifies
// SHA-256 checksums and optional Sigstore Cosign / GitHub build provenance
// attestations, and atomically replaces the running executable with rollback.
package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"vigil/internal/execsafe"
	"vigil/internal/netguard"
)

const (
	// DefaultRepo is the canonical GitHub repository slug for vigil releases.
	DefaultRepo = "Dreamer0iQ/vigil"
	// DefaultBaseURL is the base GitHub web origin used for release redirects and asset downloads.
	DefaultBaseURL = "https://github.com"
	// DefaultBinaryName is the default release binary targeted by the updater.
	DefaultBinaryName = "vigil"
	// BinaryNameCLI is the standalone cross-platform CLI/TUI release binary name.
	BinaryNameCLI = "vigil-cli"

	// DefaultCheckTTL controls how long cached release checks stay fresh.
	DefaultCheckTTL = 12 * time.Hour
	// DefaultFailureBackoff limits repeated release lookups after transient network errors.
	DefaultFailureBackoff = 1 * time.Hour

	maxArchiveBytes         int64 = 128 << 20 // 128 MiB cap on release archives and extracted binary
	maxUncompressedTarBytes int64 = 256 << 20 // 256 MiB cap on cumulative decompressed archive stream
	maxChecksumsBytes       int64 = 1 << 20   // 1 MiB cap on checksums.txt
	maxBundleBytes          int64 = 4 << 20   // 4 MiB cap on checksums.txt.bundle
	maxRedirectHops               = 10
)

// RequireSignatureFromEnv reports whether VIGIL_REQUIRE_SIGNATURE requests
// strict fail-closed cryptographic release signature verification.
func RequireSignatureFromEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("VIGIL_REQUIRE_SIGNATURE")))
	return v == "1" || v == "true" || v == "yes"
}

// ErrPermissionDenied indicates the target executable or directory is not writable
// by the current user (for example /usr/local/bin owned by root).
var ErrPermissionDenied = errors.New("permission denied writing executable")

// SignatureStatus reports how the release archive signature was verified.
type SignatureStatus string

const (
	SignatureCosign         SignatureStatus = "cosign"
	SignatureGHAttestation  SignatureStatus = "gh_attestation"
	SignaturePinnedSHA256   SignatureStatus = "pinned_sha256"
	SignatureSkippedWarning SignatureStatus = "skipped_warning"
)

var (
	reSemverTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$`)
	reHex64     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

	allowedDownloadHosts = map[string]struct{}{
		"github.com":                           {},
		"objects.githubusercontent.com":        {},
		"release-assets.githubusercontent.com": {},
	}
)

// CheckResult summarizes a local-vs-latest release version check.
type CheckResult struct {
	CurrentVersion  string    `json:"current_version"`
	LatestVersion   string    `json:"latest_version"`
	UpdateAvailable bool      `json:"update_available"`
	CheckedAt       time.Time `json:"checked_at"`
	ReleaseURL      string    `json:"release_url,omitempty"`
}

// DownloadOptions configures downloading, verifying, and extracting a release binary.
type DownloadOptions struct {
	Tag              string
	BinaryName       string
	GOOS             string
	GOARCH           string
	ExpectedSHA256   string
	RequireSignature bool
}

// DownloadResult describes a verified, extracted vigil binary staged in TempDir.
// Callers must clean up TempDir once finished.
type DownloadResult struct {
	Tag           string
	AssetName     string
	BinaryPath    string
	ArchiveSHA256 string
	BinarySHA256  string
	SigStatus     SignatureStatus
	TempDir       string
}

type updateCacheEntry struct {
	LatestVersion string    `json:"latest_version,omitempty"`
	CheckedAt     time.Time `json:"checked_at,omitempty"`
	FailedAt      time.Time `json:"failed_at,omitempty"`
}

// Client queries GitHub Releases and verifies downloaded artifacts.
type Client struct {
	Repo         string
	BaseURL      string
	BinaryName   string
	HTTPClient   *http.Client
	AllowTestURL bool // Permits http:// loopback URLs in unit tests only.
	LookPathFn   func(file string) (string, error)
	RunCmdFn     func(ctx context.Context, name string, args ...string) ([]byte, error)
	NowFn        func() time.Time
}

var updaterAllowedBinaries = []string{"cosign", "gh"}

func defaultUpdaterLookPath(file string) (string, error) {
	if err := execsafe.ValidateBinary(file, updaterAllowedBinaries); err != nil {
		return "", err
	}
	return execsafe.LookPath(file)
}

// NewClient constructs a hardened Client pointing at github.com/Dreamer0iQ/vigil.
func NewClient() *Client {
	return &Client{
		Repo:       DefaultRepo,
		BaseURL:    DefaultBaseURL,
		BinaryName: DefaultBinaryName,
		LookPathFn: defaultUpdaterLookPath,
		RunCmdFn: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return execsafe.Run(ctx, updaterAllowedBinaries, name, args...)
		},
		NowFn: time.Now,
	}
}

func (c *Client) repoSlug() string {
	r := strings.TrimSpace(c.Repo)
	if r == "" {
		return DefaultRepo
	}
	return r
}

func (c *Client) baseURL() string {
	b := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if b == "" {
		return DefaultBaseURL
	}
	return b
}

func (c *Client) now() time.Time {
	if c != nil && c.NowFn != nil {
		return c.NowFn().UTC()
	}
	return time.Now().UTC()
}

func (c *Client) lookPath(file string) (string, error) {
	if c != nil && c.LookPathFn != nil {
		return c.LookPathFn(file)
	}
	return defaultUpdaterLookPath(file)
}

func (c *Client) runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if c != nil && c.RunCmdFn != nil {
		return c.RunCmdFn(ctx, name, args...)
	}
	return execsafe.Run(ctx, updaterAllowedBinaries, name, args...)
}

func (c *Client) validateURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if c.AllowTestURL && (u.Scheme == "http" || u.Scheme == "https") {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS URL scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if _, ok := allowedDownloadHosts[host]; ok {
		return nil
	}
	baseParsed, baseErr := url.Parse(c.baseURL())
	if baseErr == nil && strings.EqualFold(host, baseParsed.Hostname()) {
		return nil
	}
	return fmt.Errorf("refusing untrusted release host %q", host)
}

func (c *Client) noRedirectClient(timeout time.Duration) *http.Client {
	if c.HTTPClient != nil {
		clone := *c.HTTPClient
		clone.Timeout = timeout
		clone.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return &clone
	}
	return netguard.NewClient(
		netguard.WithTimeout(timeout),
		netguard.WithDisableRedirects(),
		netguard.WithEgressOptions(netguard.Options{AllowLoopback: c.AllowTestURL}),
	)
}

func (c *Client) downloadClient(timeout time.Duration) *http.Client {
	checkRedir := func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirectHops {
			return errors.New("too many redirects")
		}
		return c.validateURL(req.URL.String())
	}
	if c.HTTPClient != nil {
		clone := *c.HTTPClient
		clone.Timeout = timeout
		clone.CheckRedirect = checkRedir
		return &clone
	}
	return netguard.NewClient(
		netguard.WithTimeout(timeout),
		netguard.WithCheckRedirect(checkRedir),
		netguard.WithEgressOptions(netguard.Options{AllowLoopback: c.AllowTestURL}),
	)
}

// ValidTag reports whether tag strictly matches vMAJOR.MINOR.PATCH[-prerelease].
func ValidTag(tag string) bool {
	return reSemverTag.MatchString(strings.TrimSpace(tag))
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(tag string) (parsedSemver, bool) {
	m := reSemverTag.FindStringSubmatch(strings.TrimSpace(tag))
	if len(m) < 4 {
		return parsedSemver{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	minV, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return parsedSemver{}, false
	}
	pre := ""
	if len(m) >= 5 {
		pre = m[4]
	}
	return parsedSemver{major: maj, minor: minV, patch: pat, pre: pre}, true
}

func comparePrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		ap, bp := aParts[i], bParts[i]
		if ap == bp {
			continue
		}
		an, aErr := strconv.Atoi(ap)
		bn, bErr := strconv.Atoi(bp)
		switch {
		case aErr == nil && bErr == nil:
			if an < bn {
				return -1
			}
			return 1
		case aErr == nil:
			return -1 // numeric identifiers have lower precedence than non-numeric
		case bErr == nil:
			return 1
		case ap < bp:
			return -1
		default:
			return 1
		}
	}
	switch {
	case len(aParts) < len(bParts):
		return -1
	case len(aParts) > len(bParts):
		return 1
	default:
		return 0
	}
}

// CompareVersions compares two semver tags (e.g. "v0.5.1" vs "v0.5.0").
// Returns (-1|0|1, true) when both tags are valid semver, or (0, false) otherwise.
func CompareVersions(a, b string) (int, bool) {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	if pa.major != pb.major {
		if pa.major < pb.major {
			return -1, true
		}
		return 1, true
	}
	if pa.minor != pb.minor {
		if pa.minor < pb.minor {
			return -1, true
		}
		return 1, true
	}
	if pa.patch != pb.patch {
		if pa.patch < pb.patch {
			return -1, true
		}
		return 1, true
	}
	switch {
	case pa.pre == "" && pb.pre == "":
		return 0, true
	case pa.pre == "":
		return 1, true // release > prerelease
	case pb.pre == "":
		return -1, true
	default:
		return comparePrerelease(pa.pre, pb.pre), true
	}
}

// IsUpdateAvailable reports whether latest is strictly newer than current.
// Non-semver current builds (such as "dev" or empty) never advertise updates.
func IsUpdateAvailable(current, latest string) bool {
	cur := strings.TrimSpace(current)
	if cur == "" || strings.EqualFold(cur, "dev") {
		return false
	}
	cmp, ok := CompareVersions(latest, cur)
	return ok && cmp > 0
}

// AssetName returns the official release archive name for (goos, goarch).
func AssetName(goos, goarch string) (string, bool) {
	return AssetNameForBinary(DefaultBinaryName, goos, goarch)
}

// AssetNameForBinary returns the official release archive name for the named
// release binary ("vigil" or "vigil-cli") and platform (goos, goarch).
func AssetNameForBinary(binary, goos, goarch string) (string, bool) {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		bin = DefaultBinaryName
	}
	if bin != DefaultBinaryName && bin != BinaryNameCLI {
		return "", false
	}
	switch goos {
	case "linux":
		switch goarch {
		case "amd64":
			return bin + "-linux-amd64.tar.gz", true
		case "arm64":
			return bin + "-linux-arm64.tar.gz", true
		}
	case "darwin":
		switch goarch {
		case "arm64":
			return bin + "-darwin-arm64.tar.gz", true
		case "amd64":
			return bin + "-darwin-amd64.tar.gz", true
		}
	case "windows":
		if goarch == "amd64" {
			return bin + "-windows-amd64.zip", true
		}
	}
	return "", false
}

func (c *Client) resolveBinaryName(override string) (string, error) {
	bin := strings.TrimSpace(override)
	if bin == "" && c != nil {
		bin = strings.TrimSpace(c.BinaryName)
	}
	if bin == "" {
		bin = DefaultBinaryName
	}
	if bin != DefaultBinaryName && bin != BinaryNameCLI {
		return "", fmt.Errorf("unsupported release binary %q (expected %q or %q)", bin, DefaultBinaryName, BinaryNameCLI)
	}
	return bin, nil
}

// UpdateCheckDisabled reports whether passive release checking is disabled via env.
func UpdateCheckDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("VIGIL_NO_UPDATE_CHECK")))
	return v == "1" || v == "true" || v == "yes"
}

// DefaultCachePath returns the user-level cache file path (~/.config/vigil/update_check.json).
func DefaultCachePath() string {
	home, err := os.UserHomeDir()
	if err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".config", "vigil", "update_check.json")
	}
	cfgDir, err := os.UserConfigDir()
	if err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "vigil", "update_check.json")
	}
	return ""
}

// CheckLatest resolves the latest release tag via GitHub's /releases/latest redirect
// without using the rate-limited REST API.
func (c *Client) CheckLatest(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	target := fmt.Sprintf("%s/%s/releases/latest", c.baseURL(), c.repoSlug())
	if err := c.validateURL(target); err != nil {
		return "", err
	}
	cli := c.noRedirectClient(10 * time.Second)

	doCheck := func(method string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "vigil-updater/1.0")
		// #nosec G704 -- URL strictly validated by c.validateURL against HTTPS + GitHub host allowlist
		return cli.Do(req)
	}

	resp, err := doCheck(http.MethodHead)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented ||
			(resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.TrimSpace(resp.Header.Get("Location")) == "") {
			resp, err = doCheck(http.MethodGet)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("check latest release: %w", err)
	}
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("unexpected response status %d checking %s", resp.StatusCode, target)
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return "", errors.New("missing Location redirect header on /releases/latest")
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return "", fmt.Errorf("invalid redirect Location %q: %w", loc, err)
	}
	tag := extractTagFromReleaseLocation(locURL.Path)
	if !ValidTag(tag) {
		return "", fmt.Errorf("unexpected release tag %q in redirect Location %q", tag, loc)
	}
	return tag, nil
}

func extractTagFromReleaseLocation(p string) string {
	clean := path.Clean(strings.TrimSpace(p))
	const marker = "/releases/tag/"
	idx := strings.LastIndex(clean, marker)
	if idx < 0 {
		return ""
	}
	tag := strings.Trim(clean[idx+len(marker):], "/")
	if slash := strings.IndexByte(tag, '/'); slash >= 0 {
		return ""
	}
	return tag
}

func readCacheFile(cachePath string) (updateCacheEntry, bool) {
	if strings.TrimSpace(cachePath) == "" {
		return updateCacheEntry{}, false
	}
	clean := filepath.Clean(cachePath)
	// #nosec G703 -- local user cache path derived from DefaultCachePath or explicit test path
	data, err := os.ReadFile(clean)
	if err != nil {
		return updateCacheEntry{}, false
	}
	var entry updateCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return updateCacheEntry{}, false
	}
	return entry, true
}

func writeCacheEntryAtomic(cachePath string, entry updateCacheEntry) error {
	if strings.TrimSpace(cachePath) == "" {
		return nil
	}
	clean := filepath.Clean(cachePath)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update_check-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// WriteCache updates the local release-check cache after a check or successful upgrade.
func WriteCache(cachePath, latest string, checkedAt time.Time) error {
	if !ValidTag(latest) {
		return fmt.Errorf("invalid release tag %q", latest)
	}
	if strings.TrimSpace(cachePath) == "" {
		cachePath = DefaultCachePath()
	}
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	return writeCacheEntryAtomic(cachePath, updateCacheEntry{
		LatestVersion: latest,
		CheckedAt:     checkedAt.UTC(),
	})
}

// ReadCachedCheck inspects ONLY the local cache file (zero network I/O) and returns
// (result, true) if a fresh entry exists within ttl.
func ReadCachedCheck(currentVersion, cachePath string, ttl time.Duration) (*CheckResult, bool) {
	return readCachedCheckAt(currentVersion, cachePath, ttl, time.Now().UTC())
}

func readCachedCheckAt(currentVersion, cachePath string, ttl time.Duration, now time.Time) (*CheckResult, bool) {
	cur := strings.TrimSpace(currentVersion)
	if UpdateCheckDisabled() || cur == "" || strings.EqualFold(cur, "dev") || !ValidTag(cur) {
		return nil, false
	}
	if strings.TrimSpace(cachePath) == "" {
		cachePath = DefaultCachePath()
	}
	if ttl <= 0 {
		ttl = DefaultCheckTTL
	}
	entry, ok := readCacheFile(cachePath)
	if !ok || entry.CheckedAt.IsZero() || !ValidTag(entry.LatestVersion) {
		return nil, false
	}
	if now.Sub(entry.CheckedAt) > ttl {
		return nil, false
	}
	return &CheckResult{
		CurrentVersion:  cur,
		LatestVersion:   entry.LatestVersion,
		UpdateAvailable: IsUpdateAvailable(cur, entry.LatestVersion),
		CheckedAt:       entry.CheckedAt,
	}, true
}

// CachedCheck returns a cached release check when fresh within ttl, or refreshes
// it from GitHub with a bounded timeout and failure backoff.
func (c *Client) CachedCheck(ctx context.Context, currentVersion, cachePath string, ttl time.Duration) (*CheckResult, error) {
	cur := strings.TrimSpace(currentVersion)
	if UpdateCheckDisabled() || cur == "" || strings.EqualFold(cur, "dev") || !ValidTag(cur) {
		return &CheckResult{CurrentVersion: cur}, nil
	}
	if strings.TrimSpace(cachePath) == "" {
		cachePath = DefaultCachePath()
	}
	if ttl <= 0 {
		ttl = DefaultCheckTTL
	}
	now := c.now()
	if res, ok := readCachedCheckAt(cur, cachePath, ttl, now); ok {
		res.ReleaseURL = fmt.Sprintf("%s/%s/releases/tag/%s", c.baseURL(), c.repoSlug(), res.LatestVersion)
		return res, nil
	}

	prev, hasPrev := readCacheFile(cachePath)
	if hasPrev && !prev.FailedAt.IsZero() && now.Sub(prev.FailedAt) < DefaultFailureBackoff {
		res := &CheckResult{CurrentVersion: cur, CheckedAt: prev.CheckedAt}
		if ValidTag(prev.LatestVersion) {
			res.LatestVersion = prev.LatestVersion
			res.UpdateAvailable = IsUpdateAvailable(cur, prev.LatestVersion)
		}
		return res, nil
	}

	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	latest, err := c.CheckLatest(checkCtx)
	if err != nil {
		prev.FailedAt = now
		_ = writeCacheEntryAtomic(cachePath, prev)
		return nil, err
	}

	_ = writeCacheEntryAtomic(cachePath, updateCacheEntry{
		LatestVersion: latest,
		CheckedAt:     now,
	})
	return &CheckResult{
		CurrentVersion:  cur,
		LatestVersion:   latest,
		UpdateAvailable: IsUpdateAvailable(cur, latest),
		CheckedAt:       now,
		ReleaseURL:      fmt.Sprintf("%s/%s/releases/tag/%s", c.baseURL(), c.repoSlug(), latest),
	}, nil
}

func (c *Client) downloadFile(ctx context.Context, rawURL, dstPath string, maxBytes int64) (string, error) {
	if err := c.validateURL(rawURL); err != nil {
		return "", err
	}
	cli := c.downloadClient(120 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "vigil-updater/1.0")
	// #nosec G704 -- URL strictly validated by c.validateURL (HTTPS + GitHub host allowlist + redirect validation)
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
	}

	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("download %s exceeded maximum size limit (%d bytes)", rawURL, maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ParseChecksumForAsset returns the lowercase SHA-256 hex digest for assetName
// inside checksums.txt content.
func ParseChecksumForAsset(checksumsContent, assetName string) (string, bool) {
	scanner := bufio.NewScanner(strings.NewReader(checksumsContent))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		digest := strings.TrimSpace(fields[0])
		file := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if file == assetName && reHex64.MatchString(digest) {
			return strings.ToLower(digest), true
		}
	}
	return "", false
}

// DownloadAndExtract downloads the release archive for opts.Tag, verifies SHA-256
// and optional Cosign / gh attestation signatures, and extracts the binary into a
// temporary 0700 directory.
func (c *Client) DownloadAndExtract(ctx context.Context, opts DownloadOptions) (*DownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tag := strings.TrimSpace(opts.Tag)
	if !ValidTag(tag) {
		return nil, fmt.Errorf("invalid release tag %q", opts.Tag)
	}
	binaryName, err := c.resolveBinaryName(opts.BinaryName)
	if err != nil {
		return nil, err
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	asset, ok := AssetNameForBinary(binaryName, goos, goarch)
	if !ok {
		return nil, fmt.Errorf("unsupported platform %s/%s for prebuilt %s release binaries", goos, goarch, binaryName)
	}

	pinnedHex := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if pinnedHex != "" && !reHex64.MatchString(pinnedHex) {
		return nil, fmt.Errorf("invalid --expected-sha256 (expected 64 hex characters)")
	}

	workDir, err := os.MkdirTemp("", "vigil-upd-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(workDir)
		}
	}()

	releaseBase := fmt.Sprintf("%s/%s/releases/download/%s", c.baseURL(), c.repoSlug(), tag)
	archivePath := filepath.Join(workDir, asset)
	archiveSHA, err := c.downloadFile(ctx, releaseBase+"/"+asset, archivePath, maxArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", asset, err)
	}

	checksumsPath := filepath.Join(workDir, "checksums.txt")
	hasChecksums := false
	ensureChecksumsVerified := func() error {
		if !hasChecksums {
			if _, err := c.downloadFile(ctx, releaseBase+"/checksums.txt", checksumsPath, maxChecksumsBytes); err != nil {
				return fmt.Errorf("download checksums.txt: %w", err)
			}
			hasChecksums = true
		}
		rawChecksums, err := os.ReadFile(checksumsPath)
		if err != nil {
			return err
		}
		expected, found := ParseChecksumForAsset(string(rawChecksums), asset)
		if !found {
			return fmt.Errorf("checksum entry missing for %s in checksums.txt", asset)
		}
		if archiveSHA != expected {
			return fmt.Errorf("SHA-256 mismatch for %s (expected %s, got %s)", asset, expected, archiveSHA)
		}
		return nil
	}

	if pinnedHex != "" {
		if archiveSHA != pinnedHex {
			return nil, fmt.Errorf("pinned SHA-256 mismatch for %s (expected %s, got %s)", asset, pinnedHex, archiveSHA)
		}
	} else {
		if err := ensureChecksumsVerified(); err != nil {
			return nil, err
		}
	}

	sigStatus, err := c.verifyReleaseSignature(ctx, tag, workDir, releaseBase, archivePath, checksumsPath, ensureChecksumsVerified, pinnedHex != "", opts.RequireSignature || RequireSignatureFromEnv())
	if err != nil {
		return nil, err
	}

	binPath, binSHA, err := extractReleaseBinary(archivePath, workDir, binaryName, goos, goarch)
	if err != nil {
		return nil, err
	}

	cleanup = false
	return &DownloadResult{
		Tag:           tag,
		AssetName:     asset,
		BinaryPath:    binPath,
		ArchiveSHA256: archiveSHA,
		BinarySHA256:  binSHA,
		SigStatus:     sigStatus,
		TempDir:       workDir,
	}, nil
}

func (c *Client) verifyReleaseSignature(
	ctx context.Context,
	tag, workDir, releaseBase, archivePath, checksumsPath string,
	ensureChecksumsVerified func() error,
	hasPinnedSHA, requireSig bool,
) (SignatureStatus, error) {
	repo := c.repoSlug()
	if strings.TrimSpace(tag) == "" {
		return "", errors.New("release tag is required for signature verification")
	}

	if _, err := c.lookPath("cosign"); err == nil {
		if err := ensureChecksumsVerified(); err != nil {
			return "", fmt.Errorf("cosign verification requires valid checksums.txt: %w", err)
		}
		bundlePath := filepath.Join(workDir, "checksums.txt.bundle")
		if _, err := c.downloadFile(ctx, releaseBase+"/checksums.txt.bundle", bundlePath, maxBundleBytes); err != nil {
			return "", fmt.Errorf("download checksums.txt.bundle for Sigstore verification: %w", err)
		}
		certRegex := fmt.Sprintf(`^https://github\.com/%s/\.github/workflows/release\.yml@refs/tags/%s$`, regexp.QuoteMeta(repo), regexp.QuoteMeta(tag))
		out, err := c.runCmd(ctx, "cosign", "verify-blob",
			"--bundle", bundlePath,
			"--certificate-identity-regexp", certRegex,
			"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
			checksumsPath,
		)
		if err != nil {
			return "", fmt.Errorf("sigstore cosign verification failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return SignatureCosign, nil
	}

	if _, err := c.lookPath("gh"); err == nil {
		if _, hErr := c.runCmd(ctx, "gh", "attestation", "verify", "--help"); hErr == nil {
			out, err := c.runCmd(ctx, "gh", "attestation", "verify", archivePath,
				"--repo", repo,
				"--signer-workflow", repo+"/.github/workflows/release.yml",
				"--source-ref", "refs/tags/"+tag,
			)
			if err != nil {
				return "", fmt.Errorf("GitHub attestation verification failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			return SignatureGHAttestation, nil
		}
	}

	if requireSig {
		return "", errors.New("--require-signature specified, but neither cosign nor gh (with attestation support) is installed")
	}
	if hasPinnedSHA {
		return SignaturePinnedSHA256, nil
	}
	return SignatureSkippedWarning, nil
}

func isSafeArchiveEntryPath(rawName string) (string, bool) {
	if rawName == "" || strings.ContainsRune(rawName, 0) || strings.ContainsRune(rawName, '\\') {
		return "", false
	}
	slash := strings.TrimPrefix(rawName, "./")
	if strings.HasPrefix(slash, "/") {
		return "", false
	}
	clean := path.Clean(slash)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".." {
			return "", false
		}
	}
	return clean, true
}

func isExpectedBinaryEntry(cleanPath, binaryName, goos, goarch string) bool {
	if strings.ContainsRune(cleanPath, '/') {
		return false
	}
	if strings.TrimSpace(binaryName) == "" {
		binaryName = DefaultBinaryName
	}
	if goos == "windows" {
		return cleanPath == binaryName+".exe" || cleanPath == fmt.Sprintf("%s-%s-%s.exe", binaryName, goos, goarch)
	}
	return cleanPath == binaryName || cleanPath == fmt.Sprintf("%s-%s-%s", binaryName, goos, goarch)
}

func extractReleaseBinary(archivePath, workDir, binaryName, goos, goarch string) (binPath, shaHex string, err error) {
	if strings.TrimSpace(binaryName) == "" {
		binaryName = DefaultBinaryName
	}
	if strings.HasSuffix(archivePath, ".zip") {
		return extractBinaryFromZip(archivePath, workDir, binaryName, goos, goarch)
	}
	return extractBinaryFromTarGz(archivePath, workDir, binaryName, goos, goarch)
}

type boundedArchiveReader struct {
	r         io.Reader
	remaining int64
}

func (b *boundedArchiveReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("decompressed archive exceeds %d byte safety limit", maxUncompressedTarBytes)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func extractBinaryFromTarGz(archivePath, workDir, binaryName, goos, goarch string) (string, string, error) {
	if strings.TrimSpace(binaryName) == "" {
		binaryName = DefaultBinaryName
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(io.LimitReader(f, maxArchiveBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	boundedGZ := &boundedArchiveReader{r: gz, remaining: maxUncompressedTarBytes}
	tr := tar.NewReader(boundedGZ)
	var outPath, outSHA string
	found := false

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return "", "", fmt.Errorf("refusing archive with symlink/hardlink entry %q", hdr.Name)
		}
		clean, safe := isSafeArchiveEntryPath(hdr.Name)
		if !safe {
			if hdr.Typeflag == tar.TypeDir && (hdr.Name == "." || hdr.Name == "./") {
				continue
			}
			return "", "", fmt.Errorf("refusing unsafe archive entry path %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return "", "", fmt.Errorf("refusing non-regular tar entry %q (type %v)", hdr.Name, hdr.Typeflag)
		}
		if hdr.Size < 0 || hdr.Size > maxArchiveBytes {
			return "", "", fmt.Errorf("refusing oversized tar entry %q (%d bytes)", hdr.Name, hdr.Size)
		}
		if !isExpectedBinaryEntry(clean, binaryName, goos, goarch) {
			continue
		}
		if found {
			return "", "", fmt.Errorf("archive contains multiple %s binaries", binaryName)
		}

		dstName := binaryName
		if goos == "windows" {
			dstName = binaryName + ".exe"
		}
		outPath = filepath.Join(workDir, dstName)
		outF, err := openExclusiveExecutable(outPath)
		if err != nil {
			return "", "", err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(outF, h), io.LimitReader(tr, maxArchiveBytes+1))
		closeErr := outF.Close()
		if copyErr != nil {
			return "", "", copyErr
		}
		if closeErr != nil {
			return "", "", closeErr
		}
		if n > maxArchiveBytes || n == 0 {
			return "", "", fmt.Errorf("extracted binary %q has invalid size %d", clean, n)
		}
		outSHA = hex.EncodeToString(h.Sum(nil))
		found = true
	}

	if !found {
		return "", "", fmt.Errorf("release archive does not contain %s executable", binaryName)
	}
	return outPath, outSHA, nil
}

func extractBinaryFromZip(archivePath, workDir, binaryName, goos, goarch string) (string, string, error) {
	if strings.TrimSpace(binaryName) == "" {
		binaryName = DefaultBinaryName
	}
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", "", fmt.Errorf("open zip archive: %w", err)
	}
	defer func() { _ = zr.Close() }()

	var outPath, outSHA string
	var totalDeclared uint64
	found := false

	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("refusing zip symlink entry %q", zf.Name)
		}
		clean, safe := isSafeArchiveEntryPath(zf.Name)
		if !safe {
			if zf.FileInfo().IsDir() && (zf.Name == "." || zf.Name == "./") {
				continue
			}
			return "", "", fmt.Errorf("refusing unsafe zip entry path %q", zf.Name)
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		if !zf.Mode().IsRegular() && zf.Mode().Type() != 0 {
			return "", "", fmt.Errorf("refusing non-regular zip entry %q", zf.Name)
		}
		if zf.UncompressedSize64 > uint64(maxArchiveBytes) {
			return "", "", fmt.Errorf("refusing oversized zip entry %q", zf.Name)
		}
		if totalDeclared+zf.UncompressedSize64 > uint64(maxUncompressedTarBytes) {
			return "", "", fmt.Errorf("refusing zip archive exceeding %d uncompressed bytes", maxUncompressedTarBytes)
		}
		totalDeclared += zf.UncompressedSize64
		if !isExpectedBinaryEntry(clean, binaryName, goos, goarch) {
			continue
		}
		if found {
			return "", "", fmt.Errorf("zip archive contains multiple %s binaries", binaryName)
		}

		rc, err := zf.Open()
		if err != nil {
			return "", "", err
		}
		dstName := binaryName + ".exe"
		if goos != "windows" {
			dstName = binaryName
		}
		outPath = filepath.Join(workDir, dstName)
		outF, err := openExclusiveExecutable(outPath)
		if err != nil {
			_ = rc.Close()
			return "", "", err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(outF, h), &boundedArchiveReader{r: io.LimitReader(rc, maxArchiveBytes+1), remaining: maxUncompressedTarBytes})
		closeOut := outF.Close()
		_ = rc.Close()
		if copyErr != nil {
			return "", "", copyErr
		}
		if closeOut != nil {
			return "", "", closeOut
		}
		if n > maxArchiveBytes || n == 0 {
			return "", "", fmt.Errorf("extracted zip binary %q has invalid size %d", clean, n)
		}
		outSHA = hex.EncodeToString(h.Sum(nil))
		found = true
	}

	if !found {
		return "", "", fmt.Errorf("zip archive does not contain %s.exe", binaryName)
	}
	return outPath, outSHA, nil
}

// VerifyVersionSelfCheck returns a ReplaceExecutable selfCheckFn that executes
// `binPath version` and requires the output to report the exact expectedTag
// (stopping cross-tag rollback/replay of older signed binaries).
func VerifyVersionSelfCheck(expectedTag string) func(binPath string) error {
	return VerifyBinaryVersionSelfCheck("", expectedTag)
}

// VerifyBinaryVersionSelfCheck returns a ReplaceExecutable selfCheckFn that
// executes `binPath version` and verifies both expectedBinary (if non-empty)
// and expectedTag (if non-empty) appear as exact whitespace-delimited tokens.
func VerifyBinaryVersionSelfCheck(expectedBinary, expectedTag string) func(binPath string) error {
	expectedBinary = strings.TrimSpace(expectedBinary)
	expectedTag = strings.TrimSpace(expectedTag)
	return func(binPath string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd, err := execsafe.CommandContextPath(ctx, nil, binPath, "version")
		if err != nil {
			return err
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
		}
		fields := strings.Fields(string(out))
		hasToken := func(want string) bool {
			for _, tok := range fields {
				if strings.Trim(tok, "(),;:") == want {
					return true
				}
			}
			return false
		}
		if expectedBinary != "" && !hasToken(expectedBinary) {
			return fmt.Errorf("binary self-check mismatch: expected %q, got %q", expectedBinary, strings.TrimSpace(string(out)))
		}
		if expectedTag != "" && !hasToken(expectedTag) {
			return fmt.Errorf("version self-check mismatch: expected %q, got %q", expectedTag, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

func defaultSelfCheck(binPath string) error {
	return VerifyVersionSelfCheck("")(binPath)
}

func randomStagingSuffix() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UTC().UnixNano())
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxArchiveBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyExecutableFileExclusive(src, dst string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()

	out, err := openExclusiveExecutable(dst)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxArchiveBytes+1))
	if copyErr != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return "", copyErr
	}
	if n > maxArchiveBytes || n == 0 {
		_ = out.Close()
		_ = os.Remove(dst)
		return "", fmt.Errorf("executable %s has invalid size %d", src, n)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyExecutableFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	// #nosec G302 -- staged/backup executable intentionally requires 0755 permissions
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(in, maxArchiveBytes+1)); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// ReplaceExecutable stages newBinPath inside targetPath's directory, verifies
// `version` self-check, backs up targetPath, and atomically swaps into place.
// On self-check failure after swap, RollbackExecutable restores the backup.
func ReplaceExecutable(targetPath, newBinPath string, selfCheckFn func(binPath string) error) (string, error) {
	if selfCheckFn == nil {
		selfCheckFn = defaultSelfCheck
	}
	realTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if realTarget == "" || realTarget == "." {
		return "", errors.New("target executable path is empty")
	}
	if resolved, err := filepath.EvalSymlinks(realTarget); err == nil && resolved != "" {
		realTarget = resolved
	}

	wrapPerm := func(err error) error {
		if err != nil && os.IsPermission(err) {
			return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		}
		return err
	}

	targetExists := false
	if info, statErr := os.Lstat(realTarget); statErr == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to replace non-regular executable target %s", realTarget)
		}
		targetExists = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", wrapPerm(fmt.Errorf("stat target executable %s: %w", realTarget, statErr))
	}

	dir := filepath.Dir(realTarget)
	base := filepath.Base(realTarget)
	if err := checkTargetDirSafeForRoot(dir); err != nil {
		return "", wrapPerm(err)
	}
	stagedPath := filepath.Join(dir, fmt.Sprintf(".%s.new.%s", base, randomStagingSuffix()))
	backupPath := filepath.Join(dir, fmt.Sprintf(".%s.prev.%s", base, randomStagingSuffix()))

	stagedSHA, err := copyExecutableFileExclusive(newBinPath, stagedPath)
	if err != nil {
		_ = os.Remove(stagedPath)
		return "", wrapPerm(fmt.Errorf("stage updated binary in %s: %w", dir, err))
	}
	stagedCleanup := true
	defer func() {
		if stagedCleanup {
			_ = os.Remove(stagedPath)
		}
	}()

	if preCheckSHA, hErr := fileSHA256Hex(stagedPath); hErr != nil {
		return "", fmt.Errorf("verify staged binary integrity before self-check: %w", hErr)
	} else if preCheckSHA != stagedSHA {
		return "", errors.New("staged binary digest changed before self-check; aborting update")
	}
	if err := selfCheckFn(stagedPath); err != nil {
		return "", fmt.Errorf("staged binary failed self-check: %w", err)
	}

	isWindowsTarget := runtime.GOOS == "windows" || strings.EqualFold(filepath.Ext(realTarget), ".exe")
	if targetExists {
		if isWindowsTarget {
			// On Windows a running .exe cannot be overwritten in-place, but CAN be renamed away.
			if err := os.Rename(realTarget, backupPath); err != nil {
				return "", wrapPerm(fmt.Errorf("move current executable to backup: %w", err))
			}
		} else {
			if _, err := copyExecutableFileExclusive(realTarget, backupPath); err != nil {
				return "", wrapPerm(fmt.Errorf("backup current executable to %s: %w", backupPath, err))
			}
		}
	} else {
		backupPath = ""
	}

	// Re-verify staged binary SHA-256 immediately before rename to prevent TOCTOU swap.
	preSwapSHA, hashErr := fileSHA256Hex(stagedPath)
	if hashErr != nil || preSwapSHA != stagedSHA {
		if backupPath != "" && isWindowsTarget {
			_ = os.Rename(backupPath, realTarget)
		} else if backupPath != "" {
			_ = os.Remove(backupPath)
		}
		if hashErr != nil {
			return "", fmt.Errorf("verify staged binary integrity before swap: %w", hashErr)
		}
		return "", errors.New("staged binary changed between self-check and atomic swap")
	}

	if err := os.Rename(stagedPath, realTarget); err != nil {
		if backupPath != "" && isWindowsTarget {
			_ = os.Rename(backupPath, realTarget)
		}
		return "", wrapPerm(fmt.Errorf("replace executable %s: %w", realTarget, err))
	}
	stagedCleanup = false

	if err := selfCheckFn(realTarget); err != nil {
		_ = RollbackExecutable(realTarget, backupPath)
		return "", fmt.Errorf("replaced binary failed verification (rolled back): %w", err)
	}
	return backupPath, nil
}

// RollbackExecutable restores backupPath over targetPath after an upgrade failure.
func RollbackExecutable(targetPath, backupPath string) error {
	if strings.TrimSpace(backupPath) == "" {
		return errors.New("no backup binary available for rollback")
	}
	realTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if resolved, err := filepath.EvalSymlinks(realTarget); err == nil && resolved != "" {
		realTarget = resolved
	}
	if err := os.Rename(backupPath, realTarget); err == nil {
		return nil
	}
	if err := copyExecutableFile(backupPath, realTarget); err != nil {
		return fmt.Errorf("rollback executable %s from %s: %w", realTarget, backupPath, err)
	}
	_ = os.Remove(backupPath)
	return nil
}

// CleanStaleBackups removes leftover .<base>.prev.* backup binaries inside targetPath's
// directory (useful on Windows after an earlier upgrade completes).
func CleanStaleBackups(targetPath string) {
	realTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if resolved, err := filepath.EvalSymlinks(realTarget); err == nil && resolved != "" {
		realTarget = resolved
	}
	dir := filepath.Dir(realTarget)
	prefix := "." + filepath.Base(realTarget) + ".prev."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
