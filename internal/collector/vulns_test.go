package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

type slogCaptureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *slogCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *slogCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *slogCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *slogCaptureHandler) WithGroup(string) slog.Handler      { return h }

func (h *slogCaptureHandler) hasWarnContaining(sub string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		if r.Level >= slog.LevelWarn && strings.Contains(r.Message, sub) {
			return true
		}
	}
	return false
}

func pad4(n int) string {
	s := "0000" + strings.TrimSpace(itoa(n))
	return s[len(s)-4:]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestVulnSeverityInfoAndOSVStubDrop(t *testing.T) {
	if got := vulnSeverity(core.VulnFinding{CVSS: 0, Exposed: false}); got != core.SeverityInfo {
		t.Fatalf("vulnSeverity(local CVSS 0) = %s, want info", got)
	}
	if got := vulnSeverity(core.VulnFinding{CVSS: 3.1, Exposed: false}); got != core.SeverityInfo {
		t.Fatalf("vulnSeverity(local CVSS 3.1) = %s, want info", got)
	}
	if got := vulnSeverity(core.VulnFinding{CVSS: 3.1, Exposed: true}); got != core.SeverityWarn {
		t.Fatalf("vulnSeverity(exposed CVSS 3.1) = %s, want warn", got)
	}

	// Build maxVulnDetailFetch+2 local non-KEV/non-exposed/no-service stubs plus 1 exposed stub.
	// Poll 1 enriches at most maxVulnDetailFetch stubs; unenriched local stubs must be dropped.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/querybatch") {
			var req struct {
				Queries []any `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]any, len(req.Queries))
			for i := range req.Queries {
				results[i] = map[string]any{
					"vulns": []any{
						map[string]any{"id": "UBUNTU-CVE-2026-" + pad4(i+1)},
					},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      id,
			"summary": "Enriched advisory " + id,
			"severity": []any{
				map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
			},
		})
	}))
	defer srv.Close()

	pkgs := make([]PackageRef, 0, maxVulnDetailFetch+3)
	for i := 0; i < maxVulnDetailFetch+2; i++ {
		pkgs = append(pkgs, PackageRef{Name: "local-" + pad4(i), Version: "1.0", Ecosystem: "Ubuntu:22.04:LTS"})
	}
	pkgs = append(pkgs, PackageRef{Name: "exposed-svc", Version: "1.0", Ecosystem: "Ubuntu:22.04:LTS", Exposed: true})

	vc := NewVulnsCollector("n1", time.Hour, filepath.Join(t.TempDir(), "cache.json"))
	vc.SetEndpoints(srv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vc)

	findings, err := vc.QueryOSVBatch(context.Background(), pkgs, nil)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	if len(findings) != maxVulnDetailFetch {
		t.Fatalf("expected unenriched local stubs dropped (len=%d), got %d", maxVulnDetailFetch, len(findings))
	}
	foundExposed := false
	for _, f := range findings {
		if f.Pkg == "exposed-svc" {
			foundExposed = true
		}
	}
	if !foundExposed {
		t.Fatalf("expected exposed package retained in findings")
	}
}

func TestVulnsGenerationCacheReleaseGoGOOSUmbrellaAndDedup(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/v1/querybatch"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					// pkg 0: glibc@2.35-0ubuntu3.18 (newer) with CVE + redundant zero-CVSS USN umbrella
					map[string]any{
						"vulns": []any{
							map[string]any{
								"id":       "UBUNTU-CVE-2026-1001",
								"summary":  "glibc bug",
								"severity": []map[string]string{{"type": "CVSS_V3", "score": "7.5"}},
							},
							map[string]any{
								"id":      "USN-9923-1",
								"summary": "Ubuntu umbrella advisory",
							},
						},
					},
					// pkg 1: glibc@2.35-0ubuntu3.11 (older) with same CVE -> dedup keeps oldest version!
					map[string]any{
						"vulns": []any{
							map[string]any{
								"id":       "UBUNTU-CVE-2026-1001",
								"summary":  "glibc bug",
								"severity": []map[string]string{{"type": "CVSS_V3", "score": "7.5"}},
							},
						},
					},
					// pkg 2: Go stdlib 1.23.8 (caddy) with Windows-only advisory + Linux advisory
					map[string]any{
						"vulns": []any{
							map[string]any{
								"id":      "GO-2026-9001",
								"aliases": []string{"CVE-2026-56857"},
								"summary": "Windows path handling issue",
								"affected": []any{
									map[string]any{
										"package": map[string]string{"name": "stdlib", "ecosystem": "Go"},
										"ecosystem_specific": map[string]any{
											"imports": []any{
												map[string]any{"path": "path/filepath", "goos": []string{"windows"}},
											},
										},
									},
								},
							},
							map[string]any{
								"id":      "GO-2026-9002",
								"aliases": []string{"CVE-2026-56858"},
								"summary": "Linux crypto bug",
								"affected": []any{
									map[string]any{
										"package": map[string]string{"name": "stdlib", "ecosystem": "Go"},
										"ecosystem_specific": map[string]any{
											"imports": []any{
												map[string]any{"path": "crypto/tls", "goos": []string{"linux", "darwin"}},
											},
										},
									},
								},
							},
						},
					},
					// pkg 3: Go stdlib 1.26.0 (vigil) matching same Linux CVE -> dedup merges services "caddy,vigil" and keeps 1.23.8
					map[string]any{
						"vulns": []any{
							map[string]any{
								"id":      "GO-2026-9002",
								"aliases": []string{"CVE-2026-56858"},
								"summary": "Linux crypto bug",
							},
						},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer osvSrv.Close()

	vc := NewVulnsCollector("msk-node-1", time.Hour, filepath.Join(t.TempDir(), "vulns-cache.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", osvSrv.URL+"/kev-404")
	testAllowLoopbackVulnsClient(vc)
	vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
		return []PackageRef{
			{Name: "glibc", Version: "2.35-0ubuntu3.18", Ecosystem: "Ubuntu:22.04", Exposed: true},
			{Name: "glibc", Version: "2.35-0ubuntu3.11", Ecosystem: "Ubuntu:22.04", Exposed: true},
			{Name: "stdlib", Version: "1.23.8", Ecosystem: "Go", Service: "caddy", Exposed: true},
			{Name: "stdlib", Version: "1.26.0", Ecosystem: "Go", Service: "vigil", Exposed: true},
		}
	})

	// Seed vulnCache to verify Collect preserves compact cached entries instead of wiping cold.
	vc.mu.Lock()
	vc.vulnCache["SEED-1"] = osvVuln{ID: "SEED-1"}
	vc.mu.Unlock()

	if vc.Generation() != 0 {
		t.Fatalf("expected initial Generation()=0, got %d", vc.Generation())
	}
	if _, err := vc.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if vc.Generation() != 1 {
		t.Fatalf("expected Generation()=1 after Collect, got %d", vc.Generation())
	}

	vc.mu.RLock()
	_, keptSeed := vc.vulnCache["SEED-1"]
	vc.mu.RUnlock()
	if !keptSeed {
		t.Fatalf("expected compact vulnCache entry preserved across Collect instead of wiping cold")
	}

	findings := vc.LatestVulns()
	if len(findings) != 2 {
		t.Fatalf("expected 2 deduplicated/filtered findings (glibc CVE + Linux Go CVE), got %d: %+v", len(findings), findings)
	}

	byCVE := make(map[string]core.VulnFinding)
	for _, f := range findings {
		byCVE[f.CVE] = f
	}
	glibc, ok := byCVE["CVE-2026-1001"]
	if !ok || glibc.Version != "2.35-0ubuntu3.11" {
		t.Fatalf("expected deduplicated glibc keeping oldest version 2.35-0ubuntu3.11, got %+v", glibc)
	}
	goVuln, ok := byCVE["CVE-2026-56858"]
	if !ok || goVuln.Version != "1.23.8" || goVuln.Service != "caddy,vigil" {
		t.Fatalf("expected deduplicated Go stdlib keeping 1.23.8 and merged service caddy,vigil, got %+v", goVuln)
	}
	if _, bad := byCVE["CVE-2026-56857"]; bad {
		t.Fatalf("expected GOOS=windows-only Go advisory CVE-2026-56857 filtered out")
	}
	if _, bad := byCVE["USN-9923-1"]; bad {
		t.Fatalf("expected redundant zero-CVSS umbrella USN-9923-1 dropped")
	}
}

func TestV042MediumVulnsNetguardNoRedirectKEVTTLAndCapWarn(t *testing.T) {
	t.Run("default_http_client_blocks_loopback_private_metadata_and_redirects", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`))
		}))
		defer srv.Close()

		// 1. Default VulnsCollector client MUST block loopback (127.0.0.1) via netguard.DialContext!
		vc := NewVulnsCollector("node-ssrf", time.Hour, filepath.Join(t.TempDir(), "c.json"))
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		if _, err := vc.FetchCISAKEV(context.Background()); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("expected netguard.ErrBlockedIP against loopback KEV URL, got %v", err)
		}

		// 2. Cloud metadata and RFC1918 private IPs MUST also be blocked by netguard!
		for _, blockedURL := range []string{
			"http://169.254.169.254/latest/meta-data/",
			"http://10.0.0.1/kev.json",
			"http://192.168.1.1/kev.json",
		} {
			vc.SetEndpoints("", blockedURL)
			if _, err := vc.FetchCISAKEV(context.Background()); !errors.Is(err, netguard.ErrBlockedIP) {
				t.Fatalf("URL %s: expected netguard.ErrBlockedIP, got %v", blockedURL, err)
			}
		}

		// 3. CheckRedirect MUST return http.ErrUseLastResponse (never follow 302 redirects!).
		var targetHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-9999"}]}`))
		}))
		defer targetSrv.Close()

		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/secret", http.StatusFound)
		}))
		defer redirSrv.Close()

		vcLoop := NewVulnsCollector("node-redir", time.Hour, filepath.Join(t.TempDir(), "c.json"))
		testAllowLoopbackVulnsClient(vcLoop)
		vcLoop.SetEndpoints("", redirSrv.URL)
		if _, err := vcLoop.FetchCISAKEV(context.Background()); err == nil {
			t.Fatal("expected error when KEV endpoint returns 302 redirect without following")
		}
		if targetHits.Load() != 0 {
			t.Fatalf("expected 0 hits on redirect target (CheckRedirect must block redirects), got %d", targetHits.Load())
		}
	})

	t.Run("kev_cache_24h_ttl_enforced", func(t *testing.T) {
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "vulns-cache.json")
		kevPath := filepath.Join(dir, vulnKEVCacheFilename)

		now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

		// 1. Expired persisted cisa-kev.json (25h old > 24h TTL) -> MUST be ignored!
		expired, _ := json.Marshal(vulnKEVCacheFile{
			UpdatedAt: now.Add(-25 * time.Hour),
			CVEs:      []string{"CVE-2025-1111"},
		})
		if err := os.WriteFile(kevPath, expired, 0o600); err != nil {
			t.Fatal(err)
		}
		vcExpired := NewVulnsCollector("node-kev-exp", time.Hour, cachePath)
		vcExpired.nowFn = func() time.Time { return now }
		if got := vcExpired.getOrLoadKEVCache(); len(got) != 0 {
			t.Fatalf("expected expired (>24h) cisa-kev.json ignored, got %+v", got)
		}

		// 2. Fresh persisted cisa-kev.json (23h old <= 24h TTL) -> MUST load, then expire once clock advances +2h!
		fresh, _ := json.Marshal(vulnKEVCacheFile{
			UpdatedAt: now.Add(-23 * time.Hour),
			CVEs:      []string{"CVE-2025-2222"},
		})
		if err := os.WriteFile(kevPath, fresh, 0o600); err != nil {
			t.Fatal(err)
		}
		curNow := now
		vcFresh := NewVulnsCollector("node-kev-ok", time.Hour, cachePath)
		vcFresh.nowFn = func() time.Time { return curNow }
		if got := vcFresh.getOrLoadKEVCache(); len(got) != 1 {
			t.Fatalf("expected fresh (23h) cisa-kev.json loaded, got %+v", got)
		}
		// Advance clock by 2h (25h since UpdatedAt) -> in-memory + disk cache MUST now expire!
		curNow = now.Add(2 * time.Hour)
		if got := vcFresh.getOrLoadKEVCache(); len(got) != 0 {
			t.Fatalf("expected KEV cache to expire after advancing past 24h TTL, got %+v", got)
		}
	})

	t.Run("package_inventory_cap_emits_warning_log_and_15s_timeout_constant", func(t *testing.T) {
		if vulnPkgCmdTimeout != 15*time.Second {
			t.Fatalf("vulnPkgCmdTimeout = %v, want 15s", vulnPkgCmdTimeout)
		}

		capHandler := &slogCaptureHandler{}
		origLogger := slog.Default()
		slog.SetDefault(slog.New(capHandler))
		t.Cleanup(func() { slog.SetDefault(origLogger) })

		var dpkgBuf, apkBuf, rpmBuf strings.Builder
		for i := 0; i < maxInventoryPackages+5; i++ {
			fmt.Fprintf(&dpkgBuf, "ii\tpkg-%d\t1.0-1\tsrc-%d\t1.0-1\n", i, i)
			fmt.Fprintf(&apkBuf, "apkpkg-%d-1.0.0-r0\n", i)
			fmt.Fprintf(&rpmBuf, "0\trpmpkg-%d\t1.0-1.el9\trpmpkg-%d-1.0-1.el9.src.rpm\n", i, i)
		}

		var dpkgCount, apkCount, rpmCount int
		dpkgParseQueryWithOwners([]byte(dpkgBuf.String()), "Debian:12", nil, nil, func(PackageRef) { dpkgCount++ })
		apkParseInfoWithOwners([]byte(apkBuf.String()), "Alpine:v3.20", nil, nil, func(PackageRef) { apkCount++ })
		rpmParseQueryWithOwners([]byte(rpmBuf.String()), "Red Hat", nil, nil, func(PackageRef) { rpmCount++ })

		if dpkgCount != maxInventoryPackages || apkCount != maxInventoryPackages || rpmCount != maxInventoryPackages {
			t.Fatalf("expected counts capped at %d, got dpkg=%d apk=%d rpm=%d", maxInventoryPackages, dpkgCount, apkCount, rpmCount)
		}
		for _, want := range []string{
			"dpkg package inventory exceeded maxInventoryPackages",
			"apk package inventory exceeded maxInventoryPackages",
			"rpm package inventory exceeded maxInventoryPackages",
		} {
			if !capHandler.hasWarnContaining(want) {
				t.Errorf("expected slog.Warn containing %q", want)
			}
		}
	})
}

func TestV050KernelCVERunningVersionMatching(t *testing.T) {
	t.Run("extractKernelABIPrefix", func(t *testing.T) {
		cases := []struct {
			release string
			want    string
		}{
			{"5.4.0-216-generic", "5.4.0-216"},
			{"5.15.0-164-generic", "5.15.0-164"},
			{"6.1.0-28-amd64", "6.1.0-28"},
			{"6.1.0-28-cloud-amd64", "6.1.0-28"},
			{"6.1.0-0.deb11.21-amd64", "6.1.0-0.deb11.21"},
			{"6.8.0-1018-aws", "6.8.0-1018"},
			{"5.14.0-427.37.1.el9_4.x86_64", "5.14.0-427.37.1.el9_4"},
			{"6.1.109-118.189.amzn2023.aarch64", "6.1.109-118.189.amzn2023"},
			{"5.14.21-150500.55.83-default", "5.14.21-150500.55.83"},
			{"6.6.58-0-lts", "6.6.58-0"},
			{"6.8.0", "6.8.0"},
			{"", ""},
		}
		for _, tc := range cases {
			if got := extractKernelABIPrefix(tc.release); got != tc.want {
				t.Errorf("extractKernelABIPrefix(%q) = %q, want %q", tc.release, got, tc.want)
			}
		}
	})

	t.Run("dpkg_hub_de_1_regression_drops_unbooted_kernel_and_prevents_source_downgrade", func(t *testing.T) {
		origFn := runningKernelReleaseFn
		runningKernelReleaseFn = func() string { return "5.4.0-216-generic" }
		t.Cleanup(func() { runningKernelReleaseFn = origFn })

		raw := strings.Join([]string{
			// Old unbooted kernel packages (MUST ALL be skipped!)
			"ii\tlinux-image-5.4.0-169-generic\t5.4.0-169.187\tlinux\t5.4.0-169.187",
			"ii\tlinux-modules-5.4.0-169-generic\t5.4.0-169.187\tlinux\t5.4.0-169.187",
			"ii\tlinux-headers-5.4.0-169\t5.4.0-169.187\tlinux\t5.4.0-169.187",
			"ii\tlinux-image-signed-5.4.0-169-generic\t5.4.0-169.187\tlinux-signed\t5.4.0-169.187",
			// Live running kernel packages (MUST be kept, picking highest version if multiple match!)
			"ii\tlinux-image-5.4.0-216-generic\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-modules-5.4.0-216-generic\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-headers-5.4.0-216\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-image-signed-5.4.0-216-generic\t5.4.0-216.236\tlinux-signed\t5.4.0-216.236",
			// Conflicting flavor at same ABI (lowlatency != generic -> skipped!)
			"ii\tlinux-image-5.4.0-216-lowlatency\t5.4.0-216.236\tlinux-lowlatency\t5.4.0-216.236",
			// Non-kernel package with linux- prefix (MUST NOT be skipped!)
			"ii\tlinux-firmware\t1.187.39\tlinux-firmware\t1.187.39",
			// Non-kernel source with orphaned older binary before AND after newer binary: MUST keep highest!
			"ii\tfoo-legacy-bin\t1.2.3-1ubuntu1\tfoo\t1.2.3-1ubuntu1",
			"ii\tfoo-main-bin\t1.2.3-1ubuntu4\tfoo\t1.2.3-1ubuntu4",
			"ii\tbar-main-bin\t2.0-2\tbar\t2.0-2",
			"ii\tbar-orphan-bin\t2.0-1\tbar\t2.0-1",
		}, "\n") + "\n"

		var emitted []PackageRef
		parseDPKGQueryOutput([]byte(raw), "Ubuntu:20.04:LTS", nil, func(p PackageRef) {
			emitted = append(emitted, p)
		})

		versionsByName := make(map[string][]string)
		for _, p := range emitted {
			versionsByName[p.Name] = append(versionsByName[p.Name], p.Version)
		}

		if got := versionsByName["linux"]; len(got) != 1 || got[0] != "5.4.0-216.236" {
			t.Fatalf("expected ONLY linux@5.4.0-216.236 (ZERO 5.4.0-169.187), got %v", got)
		}
		if got := versionsByName["linux-signed"]; len(got) != 1 || got[0] != "5.4.0-216.236" {
			t.Fatalf("expected ONLY linux-signed@5.4.0-216.236, got %v", got)
		}
		if got := versionsByName["linux-lowlatency"]; len(got) != 0 {
			t.Fatalf("expected conflicting flavor linux-lowlatency skipped, got %v", got)
		}
		if got := versionsByName["linux-firmware"]; len(got) != 1 || got[0] != "1.187.39" {
			t.Fatalf("expected non-kernel linux-firmware preserved, got %v", got)
		}
		if got := versionsByName["foo"]; len(got) != 1 || got[0] != "1.2.3-1ubuntu4" {
			t.Fatalf("expected highest version for source foo, got %v", got)
		}
		if got := versionsByName["bar"]; len(got) != 1 || got[0] != "2.0-2" {
			t.Fatalf("expected orphaned older binary never downgrades bar, got %v", got)
		}
	})

	t.Run("dpkg_abi_boundary_hwe_debian_and_highest_matching_version", func(t *testing.T) {
		origFn := runningKernelReleaseFn
		t.Cleanup(func() { runningKernelReleaseFn = origFn })

		// 1. Numeric boundary check: ABI "5.4.0-21" MUST NOT match "5.4.0-216"!
		runningKernelReleaseFn = func() string { return "5.4.0-21-generic" }
		rawBoundary := strings.Join([]string{
			"ii\tlinux-image-5.4.0-216-generic\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-image-5.4.0-21-generic\t5.4.0-21.25\tlinux\t5.4.0-21.25",
			"ii\tlinux-modules-5.4.0-21-generic\t5.4.0-21.26\tlinux\t5.4.0-21.26",
		}, "\n") + "\n"
		var bEmitted []PackageRef
		parseDPKGQueryOutput([]byte(rawBoundary), "Ubuntu:20.04:LTS", nil, func(p PackageRef) {
			bEmitted = append(bEmitted, p)
		})
		if len(bEmitted) != 1 || bEmitted[0].Name != "linux" || bEmitted[0].Version != "5.4.0-21.26" {
			t.Fatalf("expected boundary-safe match keeping highest 5.4.0-21.26, got %+v", bEmitted)
		}

		// 2. Debian 12 where ABI 6.1.0-28 is in binary name while version is upstream point 6.1.119-1.
		runningKernelReleaseFn = func() string { return "6.1.0-28-amd64" }
		rawDebian := strings.Join([]string{
			"ii\tlinux-image-6.1.0-25-amd64\t6.1.106-3\tlinux-signed-amd64\t6.1.106+1",
			"ii\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64\t6.1.119+1",
			"ii\tlinux-headers-6.1.0-25-common\t6.1.106-3\tlinux\t6.1.106-3",
			"ii\tlinux-headers-6.1.0-28-common\t6.1.119-1\tlinux\t6.1.119-1",
		}, "\n") + "\n"
		debByName := make(map[string]PackageRef)
		parseDPKGQueryOutput([]byte(rawDebian), "Debian:12", nil, func(p PackageRef) {
			debByName[p.Name] = p
		})
		if debByName["linux-signed-amd64"].Version != "6.1.119+1" {
			t.Fatalf("expected Debian linux-signed-amd64@6.1.119+1, got %+v", debByName)
		}
		if debByName["linux"].Version != "6.1.119-1" {
			t.Fatalf("expected Debian linux@6.1.119-1, got %+v", debByName)
		}

		// 3. Ubuntu HWE 6.8 running while stale GA 5.15 linux-image & linux-libc-dev remain installed.
		runningKernelReleaseFn = func() string { return "6.8.0-49-generic" }
		rawHWE := strings.Join([]string{
			"ii\tlinux-image-5.15.0-91-generic\t5.15.0-91.101\tlinux\t5.15.0-91.101",
			"ii\tlinux-libc-dev\t5.15.0-126.136\tlinux\t5.15.0-126.136",
			"ii\tlinux-image-6.8.0-49-generic\t6.8.0-49.49~22.04.1\tlinux-hwe-6.8\t6.8.0-49.49~22.04.1",
		}, "\n") + "\n"
		var hweEmitted []PackageRef
		parseDPKGQueryOutput([]byte(rawHWE), "Ubuntu:22.04:LTS", nil, func(p PackageRef) {
			hweEmitted = append(hweEmitted, p)
		})
		if len(hweEmitted) != 1 || hweEmitted[0].Name != "linux-hwe-6.8" || hweEmitted[0].Version != "6.8.0-49.49~22.04.1" {
			t.Fatalf("expected ONLY running linux-hwe-6.8@6.8.0-49.49~22.04.1, got %+v", hweEmitted)
		}
	})

	t.Run("rpm_and_apk_running_kernel_matching", func(t *testing.T) {
		origFn := runningKernelReleaseFn
		t.Cleanup(func() { runningKernelReleaseFn = origFn })

		// RPM (Rocky Linux 9): 2 installed kernels, only running 5.14.0-427.37.1.el9_4 should emit.
		runningKernelReleaseFn = func() string { return "5.14.0-427.37.1.el9_4.x86_64" }
		rpmRaw := strings.Join([]string{
			"(none)\tkernel-core\t5.14.0-362.24.1.el9_3\tkernel-5.14.0-362.24.1.el9_3.src.rpm",
			"(none)\tkernel\t5.14.0-362.24.1.el9_3\tkernel-5.14.0-362.24.1.el9_3.src.rpm",
			"(none)\tkernel-core\t5.14.0-427.37.1.el9_4\tkernel-5.14.0-427.37.1.el9_4.src.rpm",
			"(none)\tkernel\t5.14.0-427.37.1.el9_4\tkernel-5.14.0-427.37.1.el9_4.src.rpm",
			"1\topenssl-libs\t3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm",
		}, "\n") + "\n"
		var rpmEmitted []PackageRef
		parseRPMQueryOutput([]byte(rpmRaw), "Rocky Linux:9", nil, func(p PackageRef) {
			rpmEmitted = append(rpmEmitted, p)
		})
		if len(rpmEmitted) != 3 {
			t.Fatalf("expected 3 RPM packages (old 362 kernel skipped), got %+v", rpmEmitted)
		}
		for _, p := range rpmEmitted {
			if strings.Contains(p.Version, "362.24.1") {
				t.Fatalf("stale unbooted RPM kernel emitted: %+v", p)
			}
		}

		// Alpine (/lib/apk/db/installed): running 6.6.58-0-lts keeps ONLY linux-lts@6.6.58-r0 + non-kernel openssl.
		runningKernelReleaseFn = func() string { return "6.6.58-0-lts" }
		apkDB := strings.Join([]string{
			"P:linux-lts",
			"V:6.6.50-r0",
			"o:linux-lts",
			"",
			"P:linux-lts",
			"V:6.6.58-r0",
			"o:linux-lts",
			"",
			"P:linux-virt",
			"V:6.6.58-r0",
			"o:linux-virt",
			"",
			"P:openssl",
			"V:3.3.2-r0",
			"o:openssl",
			"",
		}, "\n")
		var apkEmitted []PackageRef
		apkParseInstalledDB([]byte(apkDB), "Alpine:v3.20", nil, nil, func(p PackageRef) {
			apkEmitted = append(apkEmitted, p)
		})
		if len(apkEmitted) != 2 {
			t.Fatalf("expected 2 APK packages (linux-lts@6.6.58-r0 and openssl), got %+v", apkEmitted)
		}
		apkByName := make(map[string]string)
		for _, p := range apkEmitted {
			apkByName[p.Name] = p.Version
		}
		if apkByName["linux-lts"] != "6.6.58-r0" || apkByName["openssl"] != "3.3.2-r0" {
			t.Fatalf("unexpected APK inventory: %+v", apkByName)
		}
		if _, bad := apkByName["linux-virt"]; bad {
			t.Fatalf("non-running Alpine kernel flavor linux-virt should be excluded: %+v", apkByName)
		}
	})
}

// TestCheckPackagePatchApkDoubleDash verifies CheckPackagePatch passes "--"
// before pkgName when invoking `apk policy` and rejects flag-like package names.
func TestCheckPackagePatchApkDoubleDash(t *testing.T) {
	if _, err := CheckPackagePatch(context.Background(), "--evil"); err == nil {
		t.Fatal("expected CheckPackagePatch to reject leading '-' package name")
	}

	pkgPatchCmdMu.Lock()
	origLook := pkgPatchLookPathFn
	origRun := pkgPatchCmdRunnerFn
	var gotName string
	var gotArgs []string
	pkgPatchLookPathFn = func(name string) (string, error) {
		if name == "apk" {
			return "/sbin/apk", nil
		}
		return "", exec.ErrNotFound
	}
	pkgPatchCmdRunnerFn = func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return []byte("openssl policy: 3.3.2-r0\n"), nil
	}
	pkgPatchCmdMu.Unlock()
	defer func() {
		pkgPatchCmdMu.Lock()
		pkgPatchLookPathFn = origLook
		pkgPatchCmdRunnerFn = origRun
		pkgPatchCmdMu.Unlock()
	}()

	out, err := CheckPackagePatch(context.Background(), "openssl")
	if err != nil {
		t.Fatalf("CheckPackagePatch(openssl) failed: %v", err)
	}
	if !strings.Contains(out, "openssl policy") {
		t.Fatalf("unexpected CheckPackagePatch output: %q", out)
	}
	if gotName != "apk" {
		t.Fatalf("invoked binary = %q, want apk", gotName)
	}
	wantArgs := []string{"policy", "--", "openssl"}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("apk args = %q, want %q", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("apk arg[%d] = %q, want %q (all=%q)", i, gotArgs[i], wantArgs[i], gotArgs)
		}
	}
}

func TestNewSafeVulnsHTTPClientHardening(t *testing.T) {
	c := newSafeVulnsHTTPClient(netguard.Options{AllowLoopback: true})
	if c.Timeout != 20*time.Second {
		t.Fatalf("Timeout = %v, want 20s", c.Timeout)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport, got %T", c.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("expected Proxy == nil so ambient HTTP_PROXY cannot hijack vulns fetches")
	}
	if tr.MaxIdleConns != 16 {
		t.Fatalf("MaxIdleConns = %d, want 16", tr.MaxIdleConns)
	}
	if tr.ResponseHeaderTimeout != 0 {
		t.Fatalf("ResponseHeaderTimeout = %v, want 0", tr.ResponseHeaderTimeout)
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Fatalf("TLSHandshakeTimeout = %v, want 10s", tr.TLSHandshakeTimeout)
	}

	var proxyHits atomic.Int32
	fakeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer fakeProxy.Close()

	t.Setenv("HTTP_PROXY", fakeProxy.URL)
	t.Setenv("HTTPS_PROXY", fakeProxy.URL)
	t.Setenv("http_proxy", fakeProxy.URL)
	t.Setenv("https_proxy", fakeProxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-4242"}]}`))
	}))
	defer kevSrv.Close()

	vc := NewVulnsCollector("node-proxy-ignore", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	testAllowLoopbackVulnsClient(vc)
	vc.SetEndpoints("", kevSrv.URL)

	kev, err := vc.FetchCISAKEV(context.Background())
	if err != nil {
		t.Fatalf("FetchCISAKEV: %v", err)
	}
	if _, ok := kev["CVE-2026-4242"]; !ok {
		t.Fatalf("expected CVE-2026-4242 in KEV set, got %+v", kev)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("SECURITY REGRESSION: vulns HTTP client routed %d request(s) through HTTP_PROXY", proxyHits.Load())
	}
}
