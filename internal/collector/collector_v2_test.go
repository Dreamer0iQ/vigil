package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func encodeProcTCPAddr(ip string, port int) string {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return fmt.Sprintf("00000000:%04X", port)
	}
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", parsed[3], parsed[2], parsed[1], parsed[0], port)
}

func writeSyntheticProcListener(t *testing.T, procRoot string, port, pid int, inode, procName, exeTarget string) {
	t.Helper()
	netDir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tcpContent := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		fmt.Sprintf("   0: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %s 1 00000000 100 0 0 10 0\n",
			encodeProcTCPAddr("0.0.0.0", port), inode)
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean any old PID dirs so only the current PID owns the socket inode.
	if entries, err := os.ReadDir(procRoot); err == nil {
		for _, e := range entries {
			if e.IsDir() && e.Name() != "net" {
				_ = os.RemoveAll(filepath.Join(procRoot, e.Name()))
			}
		}
	}

	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	fdDir := filepath.Join(pidDir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	status := fmt.Sprintf("Name:\t%s\nUid:\t1000\t1000\t1000\t1000\n", procName)
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exeTarget, filepath.Join(pidDir, "exe")); err != nil {
		t.Fatal(err)
	}
}

func TestExposureProbeCacheTTLPIDExeAndScanNow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Spin up a local listener that counts every active probe TCP connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var probeConns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			probeConns.Add(1)
			_ = conn.Close()
		}
	}()

	tmpDir := t.TempDir()
	binA := filepath.Join(tmpDir, "app-v1")
	binB := filepath.Join(tmpDir, "app-v2")
	_ = os.WriteFile(binA, []byte("v1"), 0o755)
	_ = os.WriteFile(binB, []byte("v2"), 0o755)

	procRoot := filepath.Join(tmpDir, "proc")
	writeSyntheticProcListener(t, procRoot, port, 1001, "55555", "myapp", binA)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ec := NewExposureCollector("node-cache", 30*time.Second)
	ec.procRoot = procRoot
	ec.nginxDirs = nil
	ec.systemdDirs = nil
	ec.nowFn = func() time.Time { return now }

	// 1. Initial Collect -> cache miss, active probes run.
	if _, err := ec.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	firstHits := probeConns.Load()
	if firstHits == 0 {
		t.Fatalf("expected active probes to hit listener on initial collect")
	}

	// 2. Collect 30s later with identical (localAddr, port, pid, exe) -> cache HIT, zero new probes!
	now = now.Add(30 * time.Second)
	if _, err := ec.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if got := probeConns.Load(); got != firstHits {
		t.Fatalf("expected cached probe outcome with 0 new dials at +30s, got +%d dials", got-firstHits)
	}

	// 3. New PID on same port -> immediate cache invalidation & re-probe!
	writeSyntheticProcListener(t, procRoot, port, 1002, "55556", "myapp", binA)
	now = now.Add(30 * time.Second)
	if _, err := ec.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	afterPIDHits := probeConns.Load()
	if afterPIDHits <= firstHits {
		t.Fatalf("expected new PID to invalidate probe cache and re-probe, before=%d after=%d", firstHits, afterPIDHits)
	}

	// 4. Changed exe on same PID/port -> immediate cache invalidation & re-probe!
	writeSyntheticProcListener(t, procRoot, port, 1002, "55556", "myapp", binB)
	now = now.Add(30 * time.Second)
	if _, err := ec.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	afterExeHits := probeConns.Load()
	if afterExeHits <= afterPIDHits {
		t.Fatalf("expected changed exe to invalidate probe cache and re-probe, before=%d after=%d", afterPIDHits, afterExeHits)
	}

	// 5. Within 15m TTL (+14m) -> still cached, zero new dials.
	now = now.Add(14 * time.Minute)
	if _, err := ec.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if got := probeConns.Load(); got != afterExeHits {
		t.Fatalf("expected probe cache hit at +14m (<15m TTL), got +%d dials", got-afterExeHits)
	}

	// 6. Past 15m TTL (+2m => total 16m since last probe) -> TTL expired, re-probes!
	now = now.Add(2 * time.Minute)
	if _, err := ec.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	afterTTLHits := probeConns.Load()
	if afterTTLHits <= afterExeHits {
		t.Fatalf("expected probe cache TTL expiration to re-probe, before=%d after=%d", afterExeHits, afterTTLHits)
	}

	// 7. Manual ScanNow() inside TTL -> clears cache and forces immediate re-probe!
	now = now.Add(10 * time.Second)
	if _, err := ec.ScanNow(ctx); err != nil {
		t.Fatal(err)
	}
	if got := probeConns.Load(); got <= afterTTLHits {
		t.Fatalf("expected ScanNow() to clear cache and force re-probe, before=%d after=%d", afterTTLHits, got)
	}
}

func TestVulnsProcMapsLibraryExposure(t *testing.T) {
	procRoot := t.TempDir()

	// Public listener PID 4242 (nginx) loading core shared libraries.
	pidPublicDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(pidPublicDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mapsPublic := strings.Join([]string{
		"7f8a10000000-7f8a10090000 r-xp 00000000 08:01 101 /usr/lib/x86_64-linux-gnu/libssl.so.3",
		"7f8a10100000-7f8a10400000 r-xp 00000000 08:01 102 /usr/lib/x86_64-linux-gnu/libcrypto.so.3 (deleted)",
		"7f8a10500000-7f8a10680000 r-xp 00000000 08:01 103 /lib/x86_64-linux-gnu/libc.so.6",
		"7f8a10700000-7f8a10790000 r-xp 00000000 08:01 104 /usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0",
		"7f8a10800000-7f8a10850000 r-xp 00000000 08:01 105 /usr/lib/x86_64-linux-gnu/libssh.so.4.9.6",
		"7f8a10900000-7f8a10940000 r-xp 00000000 08:01 106 /usr/lib/x86_64-linux-gnu/libpq.so.5.15",
		"7f8a10a00000-7f8a10b00000 r-xp 00000000 08:01 107 /usr/lib/x86_64-linux-gnu/libxml2.so.2.9.14",
		"7f8a10c00000-7f8a10c20000 r-xp 00000000 08:01 108 /usr/lib/x86_64-linux-gnu/libexpat.so.1.8.10",
		"7f8a10d00000-7f8a10d1c000 r-xp 00000000 08:01 109 /lib/x86_64-linux-gnu/libz.so.1.3",
		"7f8a10e00000-7f8a10e24000 r-xp 00000000 08:01 110 /usr/lib/x86_64-linux-gnu/libnghttp2.so.14.24.0",
		"7f8a10f00000-7f8a10f90000 r-xp 00000000 08:01 111 /usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.11.2",
		"7f8a11000000-7f8a111a0000 r-xp 00000000 08:01 112 /usr/lib/x86_64-linux-gnu/libgnutls.so.30.37.1",
		"7f8a11200000-7f8a112b0000 r-xp 00000000 08:01 113 /lib/x86_64-linux-gnu/libsystemd.so.0.38.0",
		"7fff12340000-7fff12360000 rw-p 00000000 00:00 0   [stack]",
	}, "\n")
	if err := os.WriteFile(filepath.Join(pidPublicDir, "maps"), []byte(mapsPublic), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-public loopback listener PID 4243 must be ignored.
	pidLocalDir := filepath.Join(procRoot, "4243")
	if err := os.MkdirAll(pidLocalDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidLocalDir, "maps"), []byte(
		"7f8a20000000-7f8a20050000 r-xp 00000000 08:01 201 /usr/lib/ld-musl-x86_64.so.1\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	ports := []core.PortExposure{
		{PID: 4242, ProcessName: "nginx", Port: 443, Public: true},
		{PID: 4243, ProcessName: "internal-tool", Port: 8080, Public: false},
	}

	exposedLibs := collectExposedLibraries(procRoot, ports)
	expectedExposed := []string{
		"openssl", "openssl-libs", "glibc", "curl", "openssh", "libssh",
		"postgresql", "postgresql-16", "libxml2", "expat", "zlib", "zlib1g",
		"nghttp2", "pcre2", "gnutls28", "gnutls", "systemd", "systemd-libs",
	}
	for _, pkg := range expectedExposed {
		svc, ok := matchExposedLibrary(pkg, exposedLibs)
		if !ok || svc != "nginx" {
			t.Errorf("expected package %q exposed via nginx /proc/<pid>/maps, got exposed=%v svc=%q", pkg, ok, svc)
		}
	}
	for _, unexposed := range []string{"musl", "vim", "tar", "bash"} {
		if _, ok := matchExposedLibrary(unexposed, exposedLibs); ok {
			t.Errorf("expected package %q NOT exposed, but matched exposedLibs", unexposed)
		}
	}
}

func TestVulnsRPMParserAndEcosystemDetection(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"rhel", "ID=\"rhel\"\nVERSION_ID=\"9.4\"\n", "Red Hat"},
		{"rocky", "ID=\"rocky\"\nVERSION_ID=\"9.3\"\n", "Rocky Linux:9"},
		{"almalinux", "ID=\"almalinux\"\nVERSION_ID=\"8.10\"\n", "AlmaLinux:8"},
		{"fedora", "ID=fedora\nVERSION_ID=41\n", "Fedora"},
		{"amazon", "ID=\"amzn\"\nVERSION_ID=\"2023\"\n", "Amazon Linux:2023"},
		{"opensuse", "ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n", "openSUSE"},
		{"fallback_like", "ID=\"customlinux\"\nID_LIKE=\"rhel fedora\"\n", "Red Hat"},
	}
	for _, tc := range cases {
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := detectRPMEcosystem(p); got != tc.want {
			t.Errorf("%s: detectRPMEcosystem() = %q, want %q", tc.name, got, tc.want)
		}
	}

	rpmOut := strings.Join([]string{
		"gpg-pubkey\t5a6340b3-6229229e\t(none)",
		"nginx\t1.24.0-2.el9\tnginx-1.24.0-2.el9.src.rpm",
		"openssl-libs\t3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm",
		"openssh-server\t8.7p1-38.el9\topenssh-8.7p1-38.el9.src.rpm",
		"vim-minimal\t8.2.2637-20.el9\tvim-8.2.2637-20.el9.src.rpm",
	}, "\n")

	ports := []core.PortExposure{
		{ProcessName: "nginx", Port: 443, Public: true},
		{ProcessName: "sshd", Port: 22, Public: true},
	}
	var got []PackageRef
	parseRPMQueryOutput([]byte(rpmOut), "Rocky Linux:9", ports, func(p PackageRef) {
		got = append(got, p)
	})

	if len(got) != 4 {
		t.Fatalf("expected 4 RPM packages (gpg-pubkey skipped), got %d: %+v", len(got), got)
	}
	byName := make(map[string]PackageRef)
	for _, p := range got {
		byName[p.Name] = p
	}
	if !byName["nginx"].Exposed || byName["nginx"].Ecosystem != "Rocky Linux:9" || byName["nginx"].Version != "1.24.0-2.el9" {
		t.Fatalf("unexpected nginx RPM pkg: %+v", byName["nginx"])
	}
	if !byName["openssh-server"].Exposed || byName["openssh-server"].Service != "sshd" {
		t.Fatalf("expected openssh-server exposed via sshd alias, got %+v", byName["openssh-server"])
	}
	if byName["vim-minimal"].Exposed {
		t.Fatalf("expected vim-minimal unexposed, got %+v", byName["vim-minimal"])
	}
	if src := extractRPMSourceName("openssl-3.0.7-27.el9.src.rpm", "3.0.7-27.el9"); src != "openssl" {
		t.Fatalf("expected source name openssl, got %q", src)
	}
}

func TestVulnsOSVPaginationPriorityAndCVSSv4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Test CVSS v4 vector parsing & fallback in parseOSVCVSSForPkg.
	critV4 := parseCVSS4Vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	if critV4 < 9.0 || critV4 > 10.0 {
		t.Fatalf("expected CVSS v4 critical score in [9.0, 10.0], got %.1f", critV4)
	}
	lowV4 := parseCVSS4Vector("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N")
	if lowV4 <= 0 || lowV4 >= 5.0 {
		t.Fatalf("expected CVSS v4 low score in (0, 5.0), got %.1f", lowV4)
	}
	if zeroV4 := parseCVSS4Vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"); zeroV4 != 0 {
		t.Fatalf("expected zero-impact CVSS v4 score 0, got %.1f", zeroV4)
	}
	if invalidV4 := parseCVSS4Vector("CVSS:4.0/BOGUS"); invalidV4 != 0 {
		t.Fatalf("expected invalid CVSS v4 vector to return 0, got %.1f", invalidV4)
	}

	v4Only := osvVuln{
		ID: "CVE-2026-4444",
		Severity: []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		}{
			{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"},
		},
	}
	if s := parseOSVCVSS(v4Only, false); s < 9.0 {
		t.Fatalf("expected parseOSVCVSS to extract CVSS_V4 fallback score >= 9.0, got %.1f", s)
	}

	// 2. Test OSV querybatch next_page_token pagination + high-value & KEV stub prioritization past 250 cap.
	var page2Seen atomic.Bool
	var mu sync.Mutex
	fetchedIDs := make(map[string]bool)

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []osvQueryItem `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "paginated-pkg" {
					if q.PageToken == "" {
						results[i] = osvBatchResult{
							Vulns:         []osvVuln{{ID: "CVE-2026-7001", Modified: "2026-12-01T00:00:00Z"}},
							NextPageToken: "tok-page-2",
						}
					} else if q.PageToken == "tok-page-2" {
						page2Seen.Store(true)
						results[i] = osvBatchResult{
							Vulns: []osvVuln{{ID: "CVE-2026-7002", Modified: "2026-12-01T00:00:00Z"}},
						}
					}
					continue
				}
				id := fmt.Sprintf("OSV-%s", q.Package.Name)
				if q.Package.Name == "kev-low-pkg" {
					id = "UBUNTU-CVE-2026-8888"
				}
				results[i] = osvBatchResult{
					Vulns: []osvVuln{{ID: id, Modified: "2026-12-01T00:00:00Z"}},
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResp{Results: results})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			mu.Lock()
			fetchedIDs[id] = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       id,
				"modified": "2026-12-01T00:00:00Z",
				"summary":  "enriched " + id,
				"severity": []map[string]string{
					{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer osvSrv.Close()

	// Put 260 low-value filler packages FIRST, then high-value ("openssl", "php8.2", "stdlib"), KEV, and paginated packages AFTER index 250!
	pkgs := make([]PackageRef, 0, 270)
	for i := 0; i < 260; i++ {
		pkgs = append(pkgs, PackageRef{Name: fmt.Sprintf("zzz-filler-%03d", i), Version: "1.0", Ecosystem: "Debian:12"})
	}
	pkgs = append(pkgs,
		PackageRef{Name: "openssl", Version: "3.0.11", Ecosystem: "Debian:12"},
		PackageRef{Name: "php8.2", Version: "8.2.10", Ecosystem: "Debian:12"},
		PackageRef{Name: "stdlib", Version: "1.22.0", Ecosystem: "Go"},
		PackageRef{Name: "kev-low-pkg", Version: "1.0", Ecosystem: "Ubuntu:22.04:LTS"},
		PackageRef{Name: "paginated-pkg", Version: "1.0", Ecosystem: "Debian:12", Exposed: true},
	)

	vc := NewVulnsCollector("node-osv", time.Hour, filepath.Join(t.TempDir(), "cache.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", "")

	kevSet := map[string]struct{}{"CVE-2026-8888": {}}
	findings, err := vc.QueryOSVBatch(ctx, pkgs, kevSet)
	if err != nil {
		t.Fatal(err)
	}
	if !page2Seen.Load() {
		t.Fatalf("expected QueryOSVBatch to follow next_page_token 'tok-page-2'")
	}

	foundPage1, foundPage2 := false, false
	for _, f := range findings {
		if f.CVE == "CVE-2026-7001" {
			foundPage1 = true
		}
		if f.CVE == "CVE-2026-7002" {
			foundPage2 = true
			if f.CVSS < 9.0 {
				t.Fatalf("expected CVSS_V4 enriched score >= 9.0 on page 2 finding, got %.1f", f.CVSS)
			}
		}
	}
	if !foundPage1 || !foundPage2 {
		t.Fatalf("expected both paginated CVEs (page1=%v, page2=%v)", foundPage1, foundPage2)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(fetchedIDs) != maxVulnDetailFetch {
		t.Fatalf("expected exactly %d enriched stubs, got %d", maxVulnDetailFetch, len(fetchedIDs))
	}
	for _, mustFetch := range []string{"CVE-2026-7001", "CVE-2026-7002", "UBUNTU-CVE-2026-8888", "OSV-openssl", "OSV-php8.2", "OSV-stdlib"} {
		if !fetchedIDs[mustFetch] {
			t.Errorf("expected prioritized stub %q to be enriched within 250 cap", mustFetch)
		}
	}
}

func TestIntrusionPersistencePathsAndBaselineStoreReload(t *testing.T) {
	// 1. Verify expanded default persistence paths include ld.so.preload, *.service, and user crontabs.
	statics, globs := defaultPersistencePaths()
	joined := strings.Join(append(statics, globs...), "\n")
	for _, want := range []string{"/etc/ld.so.preload", "/etc/systemd/system/*.service", "/var/spool/cron/crontabs/*"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected defaultPersistencePaths to include %q, got:\n%s", want, joined)
		}
	}

	// 2. Verify persistent baseline survives daemon restart via Store.GetBaseline/SetBaseline.
	st := store.NewMemoryStore()
	defer st.Close()

	watchDir := t.TempDir()
	fileA := filepath.Join(watchDir, "app.service")
	if err := os.WriteFile(fileA, []byte("[Service]\nExecStart=/usr/bin/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	procEmpty := t.TempDir()

	ic1 := NewIntrusionCollector("node-persist", time.Minute, nil, nil, nil)
	ic1.procRoot = procEmpty
	ic1.persistenceGlobs = []string{filepath.Join(watchDir, "*")}
	ic1.SetBaselineStore(st)

	// Initial run establishes baseline and persists it to Store (0 drift findings).
	f1 := ic1.AuditPersistence()
	for _, f := range f1 {
		if f.Rule == "persistence_drift" {
			t.Fatalf("expected 0 persistence_drift findings on initial baseline, got %+v", f)
		}
	}
	b, err := st.GetBaseline(context.Background(), "persistence_hashes:node-persist")
	if err != nil || b == nil || !strings.Contains(b.ValueJSON, fileA) {
		t.Fatalf("expected persistence baseline saved in store, got b=%+v err=%v", b, err)
	}

	// Simulate attacker modifying fileA and dropping a new persistence file while daemon is stopped.
	if err := os.WriteFile(fileA, []byte("[Service]\nExecStart=/tmp/backdoor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fileB := filepath.Join(watchDir, "evil.service")
	if err := os.WriteFile(fileB, []byte("[Service]\nExecStart=/tmp/implant\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Brand-new IntrusionCollector instance (simulating restart) reloads baseline from store.
	ic2 := NewIntrusionCollector("node-persist", time.Minute, nil, nil, nil)
	ic2.procRoot = procEmpty
	ic2.persistenceGlobs = []string{filepath.Join(watchDir, "*")}
	ic2.SetBaselineStore(st)

	f2 := ic2.AuditPersistence()
	var sawModifiedA, sawNewB bool
	for _, f := range f2 {
		if f.Rule == "persistence_drift" && f.File == fileA && strings.Contains(f.Detail, "modified") {
			sawModifiedA = true
		}
		if f.Rule == "persistence_drift" && f.File == fileB && strings.Contains(f.Detail, "new persistence file") {
			sawNewB = true
		}
	}
	if !sawModifiedA || !sawNewB {
		t.Fatalf("expected restarted collector to detect both modified fileA (%v) and new fileB (%v); findings=%+v", sawModifiedA, sawNewB, f2)
	}
}

func TestIntrusionLogrotateCopytruncateAndStaleSibling(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nginx-access.log")
	if err := os.WriteFile(logPath, []byte(strings.Repeat("203.0.113.1 GET / 200\n", 30)), 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-rot", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	// Initial baseline pass.
	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 findings on baseline, got %+v", fs)
	}

	// 1. Legitimate logrotate copytruncate creating <path>.1 within last 120s -> NO false positive!
	rot1 := logPath + ".1"
	if err := os.WriteFile(rot1, []byte("rotated copy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 5); err != nil {
		t.Fatal(err)
	}
	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 findings on copytruncate with fresh .1 sibling, got %+v", fs)
	}

	// 2. Legitimate copytruncate creating <path>-YYYYMMDD.gz within last 120s -> NO false positive!
	if err := os.WriteFile(logPath, []byte(strings.Repeat("line\n", 40)), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	_ = os.Remove(rot1)
	rotDate := fmt.Sprintf("%s-%s.gz", logPath, time.Now().UTC().Format("20060102"))
	if err := os.WriteFile(rotDate, []byte("gzipped"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 findings on copytruncate with fresh -YYYYMMDD.gz sibling, got %+v", fs)
	}

	// 3. Stale rotated sibling (mtime 5 minutes ago > 120s) + truncation -> MUST alert CRITICAL!
	if err := os.WriteFile(logPath, []byte(strings.Repeat("evidence\n", 50)), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	oldTime := time.Now().Add(-5 * time.Minute)
	_ = os.Chtimes(rotDate, oldTime, oldTime)
	if err := os.Truncate(logPath, 10); err != nil {
		t.Fatal(err)
	}
	fs := ic.AuditLogIntegrity(ctx)
	if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
		t.Fatalf("expected CRITICAL truncated finding when sibling is stale (>120s), got %+v", fs)
	}
}

func TestIntrusionPpollWaitAndFanotifySelfCLIRace(t *testing.T) {
	// 1. Test SYS_PPOLL waitFDReadable on a real pipe (timeout when idle, instant wakeup on write).
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rPipe.Close()
	defer wPipe.Close()

	ready, err := waitFDReadable(int(rPipe.Fd()), 20*time.Millisecond)
	if err != nil || ready {
		t.Fatalf("expected idle pipe to time out (ready=false, err=nil), got ready=%v err=%v", ready, err)
	}
	if _, err := wPipe.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ready, err = waitFDReadable(int(rPipe.Fd()), 250*time.Millisecond)
	if err != nil || !ready {
		t.Fatalf("expected readable pipe to wake immediately, got ready=%v err=%v", ready, err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("expected instant wakeup from ppoll, took %v", elapsed)
	}

	// 2. Test short-lived self-CLI race filtering vs verified external PIDs and modifications.
	procRoot := t.TempDir()
	binDir := t.TempDir()
	selfBin := filepath.Join(binDir, "vigil")
	extBin := filepath.Join(binDir, "cat")
	_ = os.WriteFile(selfBin, []byte("self"), 0o755)
	_ = os.WriteFile(extBin, []byte("ext"), 0o755)

	// PID 2001: live self CLI (same exe file).
	pidSelfCLI := filepath.Join(procRoot, "2001")
	_ = os.MkdirAll(pidSelfCLI, 0o755)
	_ = os.Symlink(selfBin, filepath.Join(pidSelfCLI, "exe"))
	_ = os.WriteFile(filepath.Join(pidSelfCLI, "comm"), []byte("vigil\n"), 0o644)

	// PID 2002: live external process reading config.yaml.
	pidExt := filepath.Join(procRoot, "2002")
	_ = os.MkdirAll(pidExt, 0o755)
	_ = os.Symlink(extBin, filepath.Join(pidExt, "exe"))
	_ = os.WriteFile(filepath.Join(pidExt, "comm"), []byte("cat\n"), 0o644)

	// PID 2003: exited external zombie (exe gone, comm still says "grep").
	pidExitedExt := filepath.Join(procRoot, "2003")
	_ = os.MkdirAll(pidExitedExt, 0o755)
	_ = os.WriteFile(filepath.Join(pidExitedExt, "comm"), []byte("grep\n"), 0o644)

	// PID 2004: completely vanished short-lived process (/proc/2004 does not exist).

	// Same-binary CLI reading config.yaml -> ignored.
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanOpen, 2001, 999); !ig {
		t.Errorf("expected same-binary CLI read of /etc/vigil/config.yaml to be ignored")
	}
	// Completely vanished short-lived process reading config.yaml -> ignored (no spurious unknown MAYDAY).
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanOpen, 2004, 999); !ig {
		t.Errorf("expected vanished short-lived process read of /etc/vigil/config.yaml to be ignored")
	}
	// PID 0 reading config.yaml -> ignored (no PID 0 unknown MAYDAY).
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanOpen, 0, 999); !ig {
		t.Errorf("expected PID 0 read of /etc/vigil/config.yaml to be ignored")
	}
	// Verified live external PID reading config.yaml -> MUST ALERT!
	if ig, comm := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanOpen, 2002, 999); ig || comm != "cat" {
		t.Errorf("expected live external PID (cat) reading config.yaml to alert, got ignore=%v comm=%q", ig, comm)
	}
	// Exited external process with comm="grep" reading config.yaml -> MUST ALERT!
	if ig, comm := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanOpen, 2003, 999); ig || comm != "grep" {
		t.Errorf("expected exited external comm (grep) reading config.yaml to alert, got ignore=%v comm=%q", ig, comm)
	}
	// ANY fanModify on /etc/vigil/config.yaml (even vanished PID or PID 0) -> MUST ALERT!
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanModify, 2004, 999); ig {
		t.Errorf("expected fanModify on /etc/vigil/config.yaml to ALWAYS alert even if PID vanished")
	}
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/config.yaml", fanModify, 0, 999); ig {
		t.Errorf("expected fanModify on /etc/vigil/config.yaml to ALWAYS alert even for PID 0")
	}
	// Vanished PID reading private key or external canary -> MUST ALERT!
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/etc/vigil/node.key", fanOpen, 2004, 999); ig {
		t.Errorf("expected vanished PID read of /etc/vigil/node.key to alert")
	}
	if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, "/srv/canary.env", fanOpen, 2004, 999); ig {
		t.Errorf("expected vanished PID read of canary file to alert")
	}
}

func TestDDOSLogsSlidingWindowAndJournaldFallback(t *testing.T) {
	// 1. 5-minute SSH sliding window catches slow brute-force split across multiple 15s polls.
	dc := NewDDOSLogsCollector("node-win", 15*time.Second, nil, nil, nil)
	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	makeSSHLines := func(ip string, n int) []string {
		out := make([]string, n)
		for i := 0; i < n; i++ {
			out[i] = fmt.Sprintf("Dec 20 14:00:00 vps sshd[100]: Failed password for invalid user admin from %s port %d ssh2", ip, 40000+i)
		}
		return out
	}

	// Poll 1 at t0: 4 failures (< 10 threshold) -> no alert yet.
	if sigs, _ := dc.AnalyzeSSHLogLines(makeSSHLines("203.0.113.55", 4), t0); len(sigs) != 0 {
		t.Fatalf("expected 0 signals after 4 failures, got %+v", sigs)
	}
	// Poll 2 at t0+90s: +4 failures (total 8 < 10) -> no alert yet.
	if sigs, _ := dc.AnalyzeSSHLogLines(makeSSHLines("203.0.113.55", 4), t0.Add(90*time.Second)); len(sigs) != 0 {
		t.Fatalf("expected 0 signals after 8 failures, got %+v", sigs)
	}
	// Poll 3 at t0+3m: +4 failures (total 12 >= 10 within 5m!) -> MUST fire ssh_brute!
	sigs, _ := dc.AnalyzeSSHLogLines(makeSSHLines("203.0.113.55", 4), t0.Add(3*time.Minute))
	if len(sigs) != 1 || sigs[0].Fingerprint != "ssh_brute:node-win:203.0.113.55" {
		t.Fatalf("expected ssh_brute signal across 5m window, got %+v", sigs)
	}
	if f, _ := sigs[0].RawData["failures"].(int); f != 12 {
		t.Fatalf("expected sliding window failure count 12, got %v", sigs[0].RawData["failures"])
	}
	// Poll 4 at t0+9m (all earlier timestamps expired past 5m): 3 failures -> 0 signals!
	if sigs, _ := dc.AnalyzeSSHLogLines(makeSSHLines("203.0.113.55", 3), t0.Add(9*time.Minute)); len(sigs) != 0 {
		t.Fatalf("expected old SSH timestamps pruned after 5m, got %+v", sigs)
	}

	// 2. 5-minute HTTP sliding window catches slow 401/403 brute-force and slow sequential ID enumeration across polls.
	makeHTTP401 := func(ip string, n int) []string {
		out := make([]string, n)
		for i := 0; i < n; i++ {
			out[i] = fmt.Sprintf(`%s - - [20/Dec/2026:14:00:00 +0000] "POST /api/login HTTP/1.1" 401 64`, ip)
		}
		return out
	}
	if s := dc.AnalyzeAccessLogLines(makeHTTP401("198.51.100.20", 12), t0); len(s) != 0 {
		t.Fatalf("expected 0 signals after 12 HTTP 401s, got %+v", s)
	}
	if s := dc.AnalyzeAccessLogLines(makeHTTP401("198.51.100.20", 12), t0.Add(1*time.Minute)); len(s) != 0 {
		t.Fatalf("expected 0 signals after 24 HTTP 401s, got %+v", s)
	}
	httpSigs := dc.AnalyzeAccessLogLines(makeHTTP401("198.51.100.20", 10), t0.Add(2*time.Minute))
	if len(httpSigs) != 1 || httpSigs[0].Fingerprint != "http_brute:node-win:198.51.100.20" {
		t.Fatalf("expected http_brute signal across 5m window (34 >= 30), got %+v", httpSigs)
	}

	// Sequential ID enumeration spread across 3 polls (6 IDs per poll = 18 total).
	for batch := 0; batch < 3; batch++ {
		var lines []string
		for i := 1; i <= 6; i++ {
			id := batch*6 + i
			lines = append(lines, fmt.Sprintf(`198.51.100.30 - - [20/Dec/2026:14:00:00 +0000] "GET /api/orders/%d HTTP/1.1" 200 256`, id))
		}
		got := dc.AnalyzeAccessLogLines(lines, t0.Add(time.Duration(batch)*time.Minute))
		if batch < 2 && len(got) != 0 {
			t.Fatalf("unexpected early id_enum at batch %d: %+v", batch, got)
		}
		if batch == 2 && (len(got) != 1 || got[0].Fingerprint != "id_enum:node-win:198.51.100.30") {
			t.Fatalf("expected id_enum across 3 polls within 5m, got %+v", got)
		}
	}

	// 3. journald fallback when /var/log/auth.log and /var/log/secure are absent (Debian 12+).
	cfg := config.DefaultConfig()
	const ownerFP = "SHA256:OwnerKeyFingerprintTest1234567890abcd"
	cfg.Security.OwnerSSHFingerprints = []string{ownerFP}
	guard := policy.NewGuard(cfg)

	missingAuth := []string{
		filepath.Join(t.TempDir(), "missing-auth.log"),
		filepath.Join(t.TempDir(), "missing-secure"),
	}
	dcJ := NewDDOSLogsCollector("node-j", 15*time.Second, guard, missingAuth, []string{filepath.Join(t.TempDir(), "missing-access.log")})
	dcJ.procRoot = t.TempDir()

	var ownerEvents []OwnerLoginEvent
	dcJ.SetOwnerNewIPCallback(func(ev OwnerLoginEvent) {
		ownerEvents = append(ownerEvents, ev)
	})

	var jLines []string
	jLines = append(jLines, "-- Boot 0123456789abcdef --")
	for i := 0; i < 11; i++ {
		jLines = append(jLines, fmt.Sprintf("2026-12-20T17:15:%02d+0000 vps1 sshd[%d]: Failed password for invalid user root from 203.0.113.88 port %d ssh2", i, 2000+i, 50000+i))
	}
	jLines = append(jLines, fmt.Sprintf("2026-12-20T17:15:20+0000 vps1 sshd[2100]: Accepted publickey for root from 198.51.100.77 port 44321 ssh2: ED25519 %s", ownerFP))
	jLines = append(jLines, "-- No entries --")

	payload := []byte(strings.Join(jLines, "\n") + "\n")
	dcJ.SetJournaldCommand(func(ctx context.Context) ([]byte, error) {
		return payload, nil
	})

	// Poll 1: detects SSH brute-force AND owner key login via journald fallback!
	jSigs1, err := dcJ.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(jSigs1) != 1 || jSigs1[0].Fingerprint != "ssh_brute:node-j:203.0.113.88" {
		t.Fatalf("expected ssh_brute from journald fallback, got %+v", jSigs1)
	}
	if len(ownerEvents) != 1 || ownerEvents[0].IP != "198.51.100.77" || !ownerEvents[0].IsNewIP {
		t.Fatalf("expected owner SSH login callback from journald fallback, got %+v", ownerEvents)
	}

	// Poll 2 with identical overlapping `--since "-2m"` journald output -> deduplicated, 0 signals!
	jSigs2, err := dcJ.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(jSigs2) != 0 {
		t.Fatalf("expected overlapping journald output to be deduplicated, got %+v", jSigs2)
	}

	// Poll 3 with 1 new timestamped line appended -> only the 1 new line is parsed!
	newerLine := "2026-12-20T17:15:35+0000 vps1 sshd[2200]: Failed password for root from 203.0.113.88 port 51999 ssh2"
	payload3 := append(append([]byte(nil), payload...), []byte(newerLine+"\n")...)
	fresh := dcJ.ParseJournaldSSHLines(payload3, time.Now().UTC())
	if len(fresh) != 1 || fresh[0] != newerLine {
		t.Fatalf("expected exactly 1 new journald line after cursor advance, got %+v", fresh)
	}
}
