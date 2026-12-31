package collector

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func testAllowLoopbackVulnsClient(vc *VulnsCollector) {
	vc.SetHTTPClient(newSafeVulnsHTTPClient(netguard.Options{AllowLoopback: true}))
}

func TestSurvivalCollectorPSIMemLeakTrendAndStatus(t *testing.T) {
	procDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(procDir, "pressure"), 0o755)
	_ = os.MkdirAll(filepath.Join(procDir, "sys/fs"), 0o755)
	_ = os.MkdirAll(filepath.Join(procDir, "sys/net/netfilter"), 0o755)
	_ = os.MkdirAll(filepath.Join(procDir, "1234"), 0o755)

	writeFiles := func(cpuStat string, memAvailKB int, psiMem string) {
		_ = os.WriteFile(filepath.Join(procDir, "pressure/cpu"), []byte("some avg10=12.50 avg60=8.00 avg300=4.00 total=100\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "pressure/memory"), []byte(psiMem), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "pressure/io"), []byte("some avg10=3.10 avg60=2.00 avg300=1.00 total=50\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "stat"), []byte(cpuStat), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "meminfo"), []byte(fmt.Sprintf("MemTotal: 1024000 kB\nMemAvailable: %d kB\nSwapTotal: 512000 kB\nSwapFree: 412000 kB\n", memAvailKB)), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "vmstat"), []byte("pswpin 100\npswpout 200\noom_kill 0\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "loadavg"), []byte("1.50 1.20 0.90 1/200 1234\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "sys/fs/file-nr"), []byte("1200\t0\t65536\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "sys/net/netfilter/nf_conntrack_count"), []byte("500\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "sys/net/netfilter/nf_conntrack_max"), []byte("10000\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "1234/status"), []byte("Name:\tapp\nVmRSS:\t204800 kB\nUid:\t1000\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procDir, "1234/cmdline"), []byte("/usr/bin/app\x00--serve"), 0o644)
	}

	sc := NewSurvivalCollector("node-1", 10*time.Second, nil)
	sc.SetProcRoot(procDir)
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 50 << 30, AvailBytes: 50 << 30, InodesTotal: 100000, InodesFree: 80000}, nil
	})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sc.SetNowFunc(func() time.Time { return now })

	// Samples 1..4 (1 min apart): 500 -> 400 -> 300 -> 200 MB avail -> leak ~100 MB/min
	avails := []int{512000, 409600, 307200, 204800}
	var sigs []core.Signal
	var err error
	for i, availKB := range avails {
		if i > 0 {
			now = now.Add(time.Minute)
		}
		psiMem := "some avg10=2.00 avg60=1.00 avg300=0.50 total=10\nfull avg10=0.00 avg60=0.00 total=0\n"
		if i == len(avails)-1 {
			psiMem = "some avg10=45.00 avg60=20.00 avg300=5.00 total=100\nfull avg10=10.00 avg60=5.00 total=20\n"
		}
		cpuStat := fmt.Sprintf("cpu %d 0 %d %d %d 0 0 0 0 0\n", 100*(i+1), 50*(i+1), 800+200*i, 50*(i+1))
		writeFiles(cpuStat, availKB, psiMem)
		sigs, err = sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
	m := sc.Latest()
	if m.PSI.CPU.SomeAvg10 != 12.5 || m.PSI.Mem.SomeAvg10 != 45.0 {
		t.Fatalf("unexpected PSI parsed: %+v", m.PSI)
	}
	if m.MemLeakMBPerMin < 90 || m.MemLeakMBPerMin > 110 {
		t.Fatalf("expected ~100 MB/min leak trend, got %.2f", m.MemLeakMBPerMin)
	}
	if m.ETAOMMMin <= 0 || m.ETAOMMMin > 10 {
		t.Fatalf("expected ETA OOM < 10 min, got %.2f", m.ETAOMMMin)
	}
	if m.Status != core.SurvivalCritical {
		t.Fatalf("expected SurvivalCritical, got %s", m.Status)
	}
	if len(sigs) == 0 || !sigs[0].ForceImmediate {
		t.Fatalf("expected ForceImmediate critical signal, got %+v", sigs)
	}
	if len(m.TopMem) != 1 || m.TopMem[0].Name != "app" {
		t.Fatalf("expected top offender app, got %+v", m.TopMem)
	}
}

func TestExposureOpenProxySSRFAndHTTPProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Mock SOCKS5 no-auth server
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s5Ln.Close()
	go func() {
		conn, err := s5Ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 3)
		if _, err := io.ReadFull(conn, buf); err == nil && buf[0] == 0x05 {
			_, _ = conn.Write([]byte{0x05, 0x00})
		}
	}()
	_, s5PortStr, _ := net.SplitHostPort(s5Ln.Addr().String())
	s5Port, _ := strconv.Atoi(s5PortStr)
	openS5, _, detailS5 := CheckOpenProxy(ctx, "127.0.0.1", s5Port)
	if !openS5 || !strings.Contains(detailS5, "SOCKS5") {
		t.Fatalf("expected SOCKS5 open proxy detection, got open=%v detail=%q", openS5, detailS5)
	}

	// 2. Mock HTTP CONNECT proxy allowing loopback SSRF
	hpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hpLn.Close()
	go func() {
		for i := 0; i < 3; i++ {
			conn, err := hpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "CONNECT ") {
					_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				}
			}(conn)
		}
	}()
	_, hpPortStr, _ := net.SplitHostPort(hpLn.Addr().String())
	hpPort, _ := strconv.Atoi(hpPortStr)
	openHTTP, ssrf, _ := CheckOpenProxy(ctx, "127.0.0.1", hpPort)
	if !openHTTP || !ssrf {
		t.Fatalf("expected HTTP CONNECT open proxy + loopback SSRF, got open=%v ssrf=%v", openHTTP, ssrf)
	}

	// 3. Mock HTTP server exposing /.env and reflecting CORS
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			_, _ = w.Write([]byte("DB_PASS=secret\n"))
			return
		}
		if orig := r.Header.Get("Origin"); orig != "" {
			w.Header().Set("Access-Control-Allow-Origin", orig)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	findings := ProbeHTTPExposure(ctx, host, port)
	joined := strings.Join(findings, "; ")
	if !strings.Contains(joined, "/.env") || !strings.Contains(joined, "CORS") {
		t.Fatalf("expected /.env and CORS findings, got %v", findings)
	}

	// 4. Post-deploy nginx/systemd config audit
	webF := AuditWebConfig("/etc/nginx/site.conf", "root /;\nautoindex on;\nlocation /static {\n alias /var/www/static/;\n}")
	if len(webF) < 3 {
		t.Fatalf("expected 3 nginx audit findings, got %+v", webF)
	}
	unitF := AuditSystemdUnit("/etc/systemd/system/app.service", "User=root\nWorkingDirectory=/root\n")
	if len(unitF) != 2 {
		t.Fatalf("expected 2 systemd audit findings, got %+v", unitF)
	}

	// 5. Proxy fan-out detector
	var conns []TCPConn
	for i := 1; i <= 25; i++ {
		conns = append(conns, TCPConn{
			PID:        777,
			State:      tcpStateEstablished,
			RemoteAddr: fmt.Sprintf("198.51.100.%d", i),
		})
	}
	if fo := DetectProxyFanOut(conns, 20); fo[777] != 25 {
		t.Fatalf("expected proxy fan-out 25 for PID 777, got %+v", fo)
	}
}

func TestLogIntegrityTruncationAndInodeSwap(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, []byte(strings.Repeat("log line\n", 50)), 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-1", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	// Baseline pass -> zero findings
	if fs := ic.AuditLogIntegrity(context.Background()); len(fs) != 0 {
		t.Fatalf("expected no findings on initial baseline, got %+v", fs)
	}

	// Truncate in-place on same inode -> must detect truncation!
	if err := os.Truncate(logPath, 10); err != nil {
		t.Fatal(err)
	}
	fs := ic.AuditLogIntegrity(context.Background())
	if len(fs) != 1 || fs[0].Kind != "truncated" {
		t.Fatalf("expected truncated finding, got %+v", fs)
	}

	// Replace with new file (new inode) without rotation sibling -> must detect inode_swap!
	tmpNew := filepath.Join(dir, "auth.log.new")
	_ = os.WriteFile(tmpNew, []byte(strings.Repeat("fresh line\n", 10)), 0o644)
	_ = os.Rename(tmpNew, logPath)

	fs2 := ic.AuditLogIntegrity(context.Background())
	if len(fs2) != 1 || fs2[0].Kind != "inode_swap" {
		t.Fatalf("expected inode_swap finding, got %+v", fs2)
	}

	// Stopped journald check
	ic.SetJournaldChecker(func(ctx context.Context) bool { return false })
	fs3 := ic.AuditLogIntegrity(context.Background())
	if len(fs3) != 1 || fs3[0].Kind != "journald_stopped" {
		t.Fatalf("expected journald_stopped finding, got %+v", fs3)
	}
}

func TestCanaryMaydayRespectsAutoFreezeGuard(t *testing.T) {
	cfg := config.DefaultConfig()
	g := policy.NewGuard(cfg)
	procRoot := t.TempDir()
	sshdDir := filepath.Join(procRoot, "999")
	if err := os.MkdirAll(sshdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/sshd", filepath.Join(sshdDir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshdDir, "status"), []byte("Name:\tsshd\nUid:\t0\t0\t0\t0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.SetProcRoot(procRoot)

	ic := NewIntrusionCollector("node-1", time.Minute, g, nil, nil)
	ic.SetAutoFreeze(true)

	var frozenPID int
	ic.SetFreezePIDFunc(func(pid int) error {
		frozenPID = pid
		return nil
	})
	var gotMayday bool
	ic.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		gotMayday = true
	})

	// Protected PID (verified root /usr/sbin/sshd via /proc) must NOT be frozen
	sigProt := ic.CheckCanaryEvent("/etc/vigil/config.yaml", 999, "sshd")
	if frozenPID != 0 || !strings.Contains(sigProt.Title, "MAYDAY") || !gotMayday {
		t.Fatalf("expected MAYDAY without freezing sshd, frozenPID=%d sig=%+v", frozenPID, sigProt)
	}

	// Non-protected PID gets auto-frozen
	sigFreeze := ic.CheckCanaryEvent("/root/canary.key", 888, "evilbin")
	if frozenPID != 888 || !strings.Contains(sigFreeze.Title, "AUTO-FROZEN") {
		t.Fatalf("expected auto-freeze on evilbin pid 888, got frozenPID=%d title=%q", frozenPID, sigFreeze.Title)
	}
}

func TestVulnsGoBuildInfoAndMockOSVKEV(t *testing.T) {
	// Parse our own running test binary using Go debug/buildinfo!
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	refs, err := InspectGoBinary(exe)
	if err != nil {
		t.Fatalf("InspectGoBinary(%s) failed: %v", exe, err)
	}
	if len(refs) == 0 {
		t.Fatalf("expected non-empty Go buildinfo refs")
	}

	// Mock CISA KEV + OSV.dev batch endpoints
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{
				{"cveID": "CVE-2026-1234"},
			},
		})
	}))
	defer kevSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []any{
				map[string]any{
					"vulns": []any{
						map[string]any{
							"id":      "GO-2026-0001",
							"aliases": []string{"CVE-2026-1234"},
							"summary": "Critical exposed vulnerability",
							"affected": []any{
								map[string]any{
									"ranges": []any{
										map[string]any{
											"events": []any{
												map[string]string{"fixed": "1.2.3"},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer osvSrv.Close()

	cachePath := filepath.Join(t.TempDir(), "vulns-cache.json")
	vc := NewVulnsCollector("node-1", time.Hour, cachePath)
	vc.SetEndpoints(osvSrv.URL, kevSrv.URL)
	testAllowLoopbackVulnsClient(vc)
	vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
		return []PackageRef{{Name: "example.com/vuln", Version: "1.0.0", Ecosystem: "Go", Service: "api", Exposed: true}}
	})

	sigs, err := vc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	vulns := vc.LatestVulns()
	if len(vulns) != 1 || !vulns[0].KEV || !vulns[0].PatchAvailable || vulns[0].PatchVersion != "1.2.3" || vulns[0].CVE != "CVE-2026-1234" {
		t.Fatalf("unexpected vuln match: %+v", vulns)
	}
	if len(sigs) != 1 || sigs[0].Severity != core.SeverityCritical || !sigs[0].ForceImmediate {
		t.Fatalf("expected critical ForceImmediate signal for exposed KEV, got %+v", sigs)
	}
}

func TestServicesDeployQuietModeAndDDOSAccessLogs(t *testing.T) {
	sc := NewServicesCollector("node-1", time.Minute)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sc.SetNowFunc(func() time.Time { return now })
	sc.listSystemdFn = func(ctx context.Context) ([]core.ServiceStatus, error) {
		return []core.ServiceStatus{{Name: "app.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"}}, nil
	}
	sc.listDockerFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return nil, nil }

	if sc.Phase() != core.DeployNormal {
		t.Fatalf("expected initial DeployNormal")
	}
	sc.SetDeployWindow(5*time.Minute, "release")
	if sc.Phase() != core.DeployDeploying {
		t.Fatalf("expected DeployDeploying")
	}
	if sigs, _ := sc.Collect(context.Background()); len(sigs) != 0 {
		t.Fatalf("expected signals suppressed during deploying, got %+v", sigs)
	}
	now = now.Add(6 * time.Minute)
	if sc.Phase() != core.DeploySettling {
		t.Fatalf("expected DeploySettling")
	}
	now = now.Add(4 * time.Minute)
	if sc.Phase() != core.DeployNormal {
		t.Fatalf("expected return to DeployNormal")
	}
	if sigs, _ := sc.Collect(context.Background()); len(sigs) != 1 {
		t.Fatalf("expected failed service signal after deploy window, got %+v", sigs)
	}

	// Access-log enumeration & traversal
	dc := NewDDOSLogsCollector("node-1", time.Minute, nil, nil, nil)
	var lines []string
	for i := 1; i <= 20; i++ {
		lines = append(lines, fmt.Sprintf(`203.0.113.99 - - [20/Dec/2026:12:00:00 +0000] "GET /api/users/%d HTTP/1.1" 200 1024`, i))
	}
	lines = append(lines, `203.0.113.50 - - [20/Dec/2026:12:00:01 +0000] "GET /static/%2e%2e/etc/passwd HTTP/1.1" 404 128`)
	sigs := dc.AnalyzeAccessLogLines(lines, now)
	if len(sigs) < 2 {
		t.Fatalf("expected enumeration + traversal signals, got %+v", sigs)
	}
}

func TestManagerDedupAndTrustRuleFiltering(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	eb := bus.New()
	ch, unsub := eb.Subscribe(8)
	defer unsub()

	mgr := NewManager(st, eb, 10*time.Minute)
	sig := core.Signal{Source: "exposure", NodeID: "n1", Fingerprint: "fp-1", Title: "test", Severity: core.SeverityWarn}
	if !mgr.Accept(ctx, sig) {
		t.Fatalf("expected first signal accepted")
	}
	if mgr.Accept(ctx, sig) {
		t.Fatalf("expected duplicate signal dropped within dedup window")
	}
	<-ch

	// Trust rule suppresses matching fingerprint
	_ = st.SaveTrustRule(ctx, &core.TrustRule{ID: "tr-1", Scope: "fingerprint", MatchExpr: "fp-trusted"})
	sigTrusted := core.Signal{Source: "exposure", NodeID: "n1", Fingerprint: "fp-trusted", Title: "trusted", Severity: core.SeverityWarn}
	if mgr.Accept(ctx, sigTrusted) {
		t.Fatalf("expected trusted signal suppressed")
	}
}

func TestDetectDPKGEcosystem(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "ubuntu plain",
			content: "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
			want:    "Ubuntu",
		},
		{
			name:    "ubuntu quoted upper",
			content: "ID=\"Ubuntu\"\n",
			want:    "Ubuntu",
		},
		{
			name:    "debian plain",
			content: "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\n",
			want:    "Debian",
		},
		{
			name:    "debian single quoted",
			content: "ID='debian'\n",
			want:    "Debian",
		},
		{
			name:    "unknown distro",
			content: "ID=alpine\n",
			want:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_"))
			if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := detectDPKGEcosystem(p); got != tc.want {
				t.Fatalf("detectDPKGEcosystem(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
	if got := detectDPKGEcosystem(filepath.Join(dir, "does-not-exist")); got != "" {
		t.Fatalf("expected empty string for missing os-release, got %q", got)
	}
}

func TestVulnsCollectAggregatesSignals(t *testing.T) {
	// Build 25 packages: 8 exposed KEV (critical), 10 non-exposed KEV (high), 7 non-KEV (warn).
	var pkgs []PackageRef
	var results []map[string]any
	var kevList []map[string]string
	for i := 0; i < 25; i++ {
		cve := fmt.Sprintf("CVE-2026-%04d", i+1)
		exposed := i < 8
		isKEV := i < 18
		if isKEV {
			kevList = append(kevList, map[string]string{"cveID": cve})
		}
		pkgs = append(pkgs, PackageRef{
			Name:      fmt.Sprintf("pkg-%d", i),
			Version:   "1.0.0",
			Ecosystem: "Ubuntu",
			Exposed:   exposed,
		})
		results = append(results, map[string]any{
			"vulns": []any{
				map[string]any{
					"id":      cve,
					"summary": "Test finding",
					"severity": []any{
						map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
					},
				},
			},
		})
	}

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": kevList})
	}))
	defer kevSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer osvSrv.Close()

	vc := NewVulnsCollector("node-agg", time.Hour, filepath.Join(t.TempDir(), "vulns-cache.json"))
	vc.SetEndpoints(osvSrv.URL, kevSrv.URL)
	testAllowLoopbackVulnsClient(vc)
	vc.SetInventoryFunc(func(ctx context.Context) []PackageRef { return pkgs })

	sigs, err := vc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := len(vc.LatestVulns()); got != 25 {
		t.Fatalf("expected all 25 individual findings retained in LatestVulns, got %d", got)
	}
	if len(sigs) != 3 {
		t.Fatalf("expected exactly 3 aggregated signals (1 per severity tier), got %d: %+v", len(sigs), sigs)
	}
	if sigs[0].Severity != core.SeverityCritical || !sigs[0].ForceImmediate || sigs[0].RawData["count"] != 8 {
		t.Fatalf("unexpected critical summary signal: %+v", sigs[0])
	}
	if !strings.Contains(sigs[0].Title, "(+3 more)") {
		t.Fatalf("expected critical summary title to note overflow count, got %q", sigs[0].Title)
	}
	if sigs[1].Severity != core.SeverityHigh || sigs[1].ForceImmediate || sigs[1].RawData["count"] != 10 {
		t.Fatalf("unexpected high summary signal: %+v", sigs[1])
	}
	if sigs[2].Severity != core.SeverityWarn || sigs[2].ForceImmediate || sigs[2].RawData["count"] != 7 {
		t.Fatalf("unexpected warn summary signal: %+v", sigs[2])
	}
}

func TestCollectorHardeningOSVStubFanOutSOCKSSSRFCaddyAndOOMDelta(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. OSV.dev real querybatch {id, modified} stub + follow-up GET /v1/vulns/<id>.
	var detailHits int
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []map[string]string{{"cveID": "CVE-2026-9999"}}})
	}))
	defer kevSrv.Close()
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					map[string]any{"vulns": []any{map[string]string{"id": "GHSA-test-1", "modified": "2026-12-01T00:00:00Z"}}},
				},
			})
			return
		}
		if r.URL.Path == "/v1/vulns/GHSA-test-1" {
			detailHits++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-test-1",
				"aliases":           []string{"CVE-2026-9999"},
				"summary":           "Enriched from /v1/vulns",
				"database_specific": map[string]string{"severity": "CRITICAL"},
				"affected": []any{
					map[string]any{"ranges": []any{map[string]any{"events": []any{map[string]string{"fixed": "2.0.0"}}}}},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer osvSrv.Close()

	vc := NewVulnsCollector("n1", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", kevSrv.URL)
	testAllowLoopbackVulnsClient(vc)
	vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
		svc, exp := correlatePackageExposure("php8.3-fpm", []core.PortExposure{{ProcessName: "php-fpm", Public: true}})
		return []PackageRef{{Name: "php8.3-fpm", Version: "8.3.1", Ecosystem: "Ubuntu", Service: svc, Exposed: exp}}
	})
	if _, err := vc.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	vs := vc.LatestVulns()
	if detailHits != 1 || len(vs) != 1 || !vs[0].KEV || !vs[0].Exposed || vs[0].CVE != "CVE-2026-9999" || vs[0].PatchVersion != "2.0.0" {
		t.Fatalf("unexpected OSV stub enrichment: hits=%d vulns=%+v", detailHits, vs)
	}

	// 2. DetectProxyFanOut must ignore inbound client sockets on PID's listening port.
	var inboundConns []TCPConn
	inboundConns = append(inboundConns, TCPConn{PID: 42, State: tcpStateListen, LocalPort: 443})
	for i := 1; i <= 25; i++ {
		inboundConns = append(inboundConns, TCPConn{PID: 42, State: tcpStateEstablished, LocalPort: 443, RemoteAddr: fmt.Sprintf("198.51.100.%d", i)})
	}
	if fo := DetectProxyFanOut(inboundConns, 20); len(fo) != 0 {
		t.Fatalf("expected inbound web visitors excluded from proxy fan-out, got %+v", fo)
	}

	// 3. SOCKS5 loopback-SSRF (rep=0x05 refused -> SSRF true; rep=0x02 blocked -> SSRF false).
	startSOCKS5 := func(rep byte) int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			greet := make([]byte, 3)
			if _, err := io.ReadFull(c, greet); err != nil {
				return
			}
			_, _ = c.Write([]byte{0x05, 0x00})
			req := make([]byte, 10)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}()
		_, ps, _ := net.SplitHostPort(ln.Addr().String())
		p, _ := strconv.Atoi(ps)
		return p
	}
	if open, ssrf, _ := CheckOpenProxy(ctx, "127.0.0.1", startSOCKS5(0x05)); !open || !ssrf {
		t.Fatalf("expected SOCKS5 rep=0x05 flagged as SSRF, got open=%v ssrf=%v", open, ssrf)
	}
	if open, ssrf, _ := CheckOpenProxy(ctx, "127.0.0.1", startSOCKS5(0x02)); !open || ssrf {
		t.Fatalf("expected SOCKS5 rep=0x02 blocked (ssrf=false), got open=%v ssrf=%v", open, ssrf)
	}

	// 4. Caddy JSON access log + query param ID enumeration.
	dc := NewDDOSLogsCollector("n1", time.Minute, nil, nil, nil)
	var jlines []string
	for i := 1; i <= 18; i++ {
		jlines = append(jlines, fmt.Sprintf(`{"request":{"remote_ip":"203.0.113.77","uri":"/api/item?id=%d"},"status":200,"size":512}`, i))
	}
	jsigs := dc.AnalyzeAccessLogLines(jlines, time.Now().UTC())
	if len(jsigs) != 1 || !strings.Contains(jsigs[0].Fingerprint, "id_enum:") {
		t.Fatalf("expected Caddy JSON query ID enumeration signal, got %+v", jsigs)
	}

	// 5. Survival OOM delta: baseline oom_kill=5 -> 0 recent, then 7 -> 2 recent (Critical).
	procDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(procDir, "vmstat"), []byte("pswpin 0\npswpout 0\noom_kill 5\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal: 1024000 kB\nMemAvailable: 900000 kB\n"), 0o644)
	sc := NewSurvivalCollector("n1", 10*time.Second, nil)
	sc.SetProcRoot(procDir)
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 1000, InodesFree: 900}, nil
	})
	_, _ = sc.Collect(ctx)
	if sc.Latest().OOMKillsRecent != 0 || sc.Latest().Status != core.SurvivalOK {
		t.Fatalf("expected baseline OOM delta=0 OK, got %+v", sc.Latest())
	}
	_ = os.WriteFile(filepath.Join(procDir, "vmstat"), []byte("pswpin 0\npswpout 0\noom_kill 7\n"), 0o644)
	_, _ = sc.Collect(ctx)
	if sc.Latest().OOMKillsRecent != 2 || sc.Latest().Status != core.SurvivalCritical {
		t.Fatalf("expected OOM delta=2 Critical, got delta=%d status=%s", sc.Latest().OOMKillsRecent, sc.Latest().Status)
	}
}

func TestStartCanaryWatcherTriggersAndCancelsCleanly(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux fanotify/inotify kernel watcher")
	}
	canary := filepath.Join(t.TempDir(), "secret_canary.env")
	if err := os.WriteFile(canary, []byte("TOKEN=canary"), 0o600); err != nil {
		t.Fatal(err)
	}
	ic := NewIntrusionCollector("test-node", time.Minute, nil, []string{canary}, nil)
	hit := make(chan core.Signal, 4)
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		select {
		case hit <- sig:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ic.StartCanaryWatcher(ctx, ready)
	}()

	<-ready
	if _, err := os.ReadFile(canary); err != nil {
		cancel()
		t.Fatal(err)
	}

	select {
	case sig := <-hit:
		if sig.Severity != core.SeverityCritical || !sig.ForceImmediate {
			t.Fatalf("unexpected canary signal: %+v", sig)
		}
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for StartCanaryWatcher MAYDAY callback")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on cancel, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StartCanaryWatcher did not exit cleanly after context cancellation")
	}
}

func TestPathTraversalSeverityTiers(t *testing.T) {
	dc := NewDDOSLogsCollector("node-1", time.Minute, nil, nil, nil)
	now := time.Now().UTC()
	var lines []string
	// 1 hit with 200 OK -> High
	lines = append(lines, `198.51.100.1 - - [24/Dec/2026:12:00:00 +0000] "GET /download?file=../../etc/passwd HTTP/1.1" 200 1024`)
	// 5 hits with 404 -> Info
	for i := 0; i < 5; i++ {
		lines = append(lines, `198.51.100.2 - - [24/Dec/2026:12:00:01 +0000] "GET /static/%2e%2e/etc/passwd HTTP/1.1" 404 128`)
	}
	// 12 hits with 404 -> Warn
	for i := 0; i < 12; i++ {
		lines = append(lines, `198.51.100.3 - - [24/Dec/2026:12:00:02 +0000] "GET /static/../etc/passwd HTTP/1.1" 404 128`)
	}
	// 50 hits with 404 -> High
	for i := 0; i < 50; i++ {
		lines = append(lines, `198.51.100.4 - - [24/Dec/2026:12:00:03 +0000] "GET /static/../etc/shadow HTTP/1.1" 404 128`)
	}

	sigs := dc.AnalyzeAccessLogLines(lines, now)
	gotSev := make(map[string]core.Severity)
	gotSuccess := make(map[string]int)
	for _, s := range sigs {
		ip, _ := s.RawData["ip"].(string)
		gotSev[ip] = s.Severity
		if sh, ok := s.RawData["success_hits"].(int); ok {
			gotSuccess[ip] = sh
		}
	}

	if gotSev["198.51.100.1"] != core.SeverityHigh || gotSuccess["198.51.100.1"] != 1 {
		t.Fatalf("expected 1x 200 traversal -> high with success_hits=1, got sev=%q success=%d", gotSev["198.51.100.1"], gotSuccess["198.51.100.1"])
	}
	if gotSev["198.51.100.2"] != core.SeverityInfo {
		t.Fatalf("expected 5x 404 traversal -> info, got %q", gotSev["198.51.100.2"])
	}
	if gotSev["198.51.100.3"] != core.SeverityWarn {
		t.Fatalf("expected 12x 404 traversal -> warn, got %q", gotSev["198.51.100.3"])
	}
	if gotSev["198.51.100.4"] != core.SeverityHigh {
		t.Fatalf("expected 50x 404 traversal -> high, got %q", gotSev["198.51.100.4"])
	}
}

func TestManagerSeverityEscalationBypass(t *testing.T) {
	mgr := NewManager(nil, nil, 10*time.Minute)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return now }

	fp := "path_traversal:msk-node-1:198.51.100.77"
	if !mgr.Accept(context.Background(), core.Signal{Source: "ddos_logs", Fingerprint: fp, Severity: core.SeverityInfo}) {
		t.Fatalf("expected initial info signal accepted")
	}
	// Same severity within window -> suppressed.
	now = now.Add(30 * time.Second)
	if mgr.Accept(context.Background(), core.Signal{Source: "ddos_logs", Fingerprint: fp, Severity: core.SeverityInfo}) {
		t.Fatalf("expected duplicate info signal suppressed")
	}
	// Severity escalates info -> warn within dedupWindow -> MUST bypass dedup!
	now = now.Add(15 * time.Second)
	if !mgr.Accept(context.Background(), core.Signal{Source: "ddos_logs", Fingerprint: fp, Severity: core.SeverityWarn}) {
		t.Fatalf("expected info -> warn escalation to bypass dedupWindow")
	}
	// Severity escalates warn -> high within dedupWindow -> MUST bypass dedup!
	now = now.Add(15 * time.Second)
	if !mgr.Accept(context.Background(), core.Signal{Source: "ddos_logs", Fingerprint: fp, Severity: core.SeverityHigh}) {
		t.Fatalf("expected warn -> high escalation to bypass dedupWindow")
	}
}

func TestServicesIgnoresDisabledAndBenignOneshotFailedUnits(t *testing.T) {
	sc := NewServicesCollector("hub-de-1", time.Minute)
	sc.listDockerFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return nil, nil }
	sc.listSystemdFn = func(ctx context.Context) ([]core.ServiceStatus, error) {
		return []core.ServiceStatus{
			{Name: "systemd-networkd-wait-online.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"},
			{Name: "man-db.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"},
			{Name: "apt-daily.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"},
			{Name: "apt-daily-upgrade.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"},
			{Name: "tinyproxy.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"},
			{Name: "nginx.service", Kind: core.ServiceKindSystemd, State: "failed", SubState: "failed"},
		}, nil
	}
	sc.unitFileStateFn = func(ctx context.Context, unit string) string {
		if unit == "tinyproxy.service" {
			return "disabled"
		}
		return "enabled"
	}

	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 1 || sigs[0].Fingerprint != "service_down:hub-de-1:systemd:nginx.service" {
		t.Fatalf("expected only enabled nginx.service alerted, got %+v", sigs)
	}
}

func TestV042MediumServicesDockerHardeningAndCleanSubState(t *testing.T) {
	// 1. Sensitive host mount prefix matching via pathWithinDir + benign allowlist & boundary checks.
	sensitivePaths := []string{
		"/etc/cron.d/evil",
		"/etc/pam.d/sshd",
		"/etc/shadow",
		"/var/run/dbus/system_bus_socket",
		"/run/systemd/private",
		"/dev/kmsg",
		"/dev/sda1",
		"/proc/sysrq-trigger",
		"/proc/sys/kernel/core_pattern",
		"/root/.ssh",
	}
	for _, p := range sensitivePaths {
		if !svcIsSensitiveHostMount(p) {
			t.Errorf("svcIsSensitiveHostMount(%q) = false, want true", p)
		}
	}
	benignPaths := []string{
		"/etc/localtime",
		"/etc/timezone",
		"/etc2/app",
		"/running/app",
		"/data/uploads",
		"/var/lib/app",
	}
	for _, p := range benignPaths {
		if svcIsSensitiveHostMount(p) {
			t.Errorf("svcIsSensitiveHostMount(%q) = true, want false", p)
		}
	}

	// 2. NET_ADMIN / BPF capability detection.
	for _, capName := range []string{"NET_ADMIN", "CAP_NET_ADMIN", "BPF", "CAP_BPF"} {
		if norm, ok := svcIsDangerousCap(capName); !ok || norm == "" {
			t.Errorf("svcIsDangerousCap(%q) = (%q, %v), want risky=true", capName, norm, ok)
		}
	}

	// 3. Container inspect limit raised from 50 to 200 + restarting state + UsernsMode=host + label=disable + clean SubState (no stale_age!).
	var psLines []string
	for i := 0; i < 180; i++ {
		row := fmt.Sprintf(`{"ID":"stop%08d","Names":"stopped-%d","Image":"alpine","State":"exited","Status":"Exited (0) 1d ago","Mounts":""}`, i, i)
		psLines = append(psLines, row)
	}
	psLines = append(psLines,
		`{"ID":"rest00000001","Names":"crash-escape","Image":"evil:latest","State":"restarting","Status":"Restarting (1) 2s ago","Mounts":""}`,
		`{"ID":"old000000002","Names":"old-benign","Image":"nginx:1.25","State":"running","Status":"Up 10 months","Mounts":""}`,
	)

	var inspectedIDs []string
	runCmd := func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "ps" {
			return []byte(strings.Join(psLines, "\n") + "\n"), nil
		}
		if len(args) > 0 && args[0] == "inspect" {
			inspectedIDs = append([]string(nil), args[1:]...)
			return []byte(`[
				{
					"Id": "rest00000001ffff",
					"Name": "/crash-escape",
					"Created": "2024-01-01T00:00:00Z",
					"HostConfig": {
						"Privileged": false,
						"CapAdd": ["CAP_NET_ADMIN", "BPF"],
						"UsernsMode": "host",
						"SecurityOpt": ["label=disable"]
					},
					"Mounts": [
						{"Type": "bind", "Source": "/etc/cron.d/implant"},
						{"Type": "bind", "Source": "/proc/sys/kernel"}
					]
				},
				{
					"Id": "old000000002ffff",
					"Name": "/old-benign",
					"Created": "2024-01-01T00:00:00Z",
					"HostConfig": {"Privileged": false},
					"Mounts": [{"Type": "bind", "Source": "/etc/localtime"}]
				}
			]`), nil
		}
		return nil, fmt.Errorf("unexpected cmd: %v", args)
	}

	svcs, err := svcListDockerWithRunner(context.Background(), runCmd)
	if err != nil {
		t.Fatal(err)
	}
	if len(inspectedIDs) != 182 {
		t.Fatalf("expected all 182 containers inspected (limit raised to 200), got %d", len(inspectedIDs))
	}

	// Verify old container SubState has NO noisy stale_age tag!
	for _, s := range svcs {
		if strings.Contains(s.SubState, "stale_age=") {
			t.Fatalf("expected clean SubState without stale_age drift for %s, got %q", s.Name, s.SubState)
		}
	}

	// Collect during Deploy Quiet Mode: restarting risky container MUST STILL emit docker_risk!
	sc := NewServicesCollector("node-svc-v042", time.Minute)
	sc.SetDeployWindow(10*time.Minute, "deploy")
	sc.listSystemdFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return nil, nil }
	sc.listDockerFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return svcs, nil }

	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 1 || sigs[0].Fingerprint != "docker_risk:node-svc-v042:crash-escape" {
		t.Fatalf("expected docker_risk for restarting crash-escape during deploy quiet mode, got %+v", sigs)
	}
	for _, want := range []string{"NET_ADMIN", "BPF", "userns", "label=disable", "/etc/cron.d/implant", "/proc/sys/kernel"} {
		if !strings.Contains(sigs[0].Title, want) {
			t.Errorf("docker_risk title missing %q: %q", want, sigs[0].Title)
		}
	}
}

func TestV042MediumManagerConcurrentAcceptRaceAndOldestEviction(t *testing.T) {
	t.Run("concurrent_accept_same_fingerprint_serialized_no_duplicate_delivery", func(t *testing.T) {
		mgr := NewManager(nil, nil, 10*time.Minute)
		var deliveries atomic.Int32
		mgr.SetSignalHandlerWithResult(func(_ context.Context, sig core.Signal) bool {
			// Slow handler amplifies any check-then-commit TOCTOU race.
			time.Sleep(15 * time.Millisecond)
			deliveries.Add(1)
			return true
		})

		const workers = 40
		start := make(chan struct{})
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok := mgr.Accept(context.Background(), core.Signal{
					Source:      "ddos_logs",
					NodeID:      "n1",
					Fingerprint: "ssh_brute:n1:203.0.113.5",
					Title:       "SSH brute-force",
					Severity:    core.SeverityHigh,
				})
				if ok {
					accepted.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if accepted.Load() != 1 || deliveries.Load() != 1 {
			t.Fatalf("expected EXACTLY 1 accepted & 1 delivery across %d concurrent callers, got accepted=%d deliveries=%d",
				workers, accepted.Load(), deliveries.Load())
		}
	})

	t.Run("unrelated_fingerprint_not_blocked_and_clear_in_handler_no_deadlock", func(t *testing.T) {
		mgr := NewManager(nil, nil, 10*time.Minute)
		slowStarted := make(chan struct{})
		releaseSlow := make(chan struct{})
		mgr.SetSignalHandler(func(_ context.Context, sig core.Signal) {
			if sig.Fingerprint == "fp-slow" {
				close(slowStarted)
				<-releaseSlow
			}
			// Calling ClearFingerprint inside handler must NOT deadlock!
			if sig.Fingerprint == "fp-fast" {
				mgr.ClearFingerprint("fp-nonexistent")
			}
		})

		doneSlow := make(chan bool, 1)
		go func() {
			doneSlow <- mgr.Accept(context.Background(), core.Signal{Fingerprint: "fp-slow", Severity: core.SeverityWarn})
		}()
		<-slowStarted

		doneFast := make(chan bool, 1)
		go func() {
			doneFast <- mgr.Accept(context.Background(), core.Signal{Fingerprint: "fp-fast", Severity: core.SeverityHigh})
		}()
		select {
		case ok := <-doneFast:
			if !ok {
				t.Fatal("expected fp-fast accepted")
			}
		case <-time.After(1 * time.Second):
			t.Fatal("fp-fast was unexpectedly blocked by unrelated fp-slow")
		}
		close(releaseSlow)
		if !<-doneSlow {
			t.Fatal("expected fp-slow accepted")
		}
	})

	t.Run("oldest_entries_evicted_deterministically_at_cap", func(t *testing.T) {
		mgr := NewManager(nil, nil, 10*time.Minute)
		mgr.maxLastSeen = 6
		baseTS := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		curTS := baseTS
		mgr.nowFn = func() time.Time { return curTS }

		// Insert fp-01..fp-06 with strictly increasing timestamps.
		for i := 1; i <= 6; i++ {
			curTS = baseTS.Add(time.Duration(i) * time.Second)
			fp := fmt.Sprintf("fp-%02d", i)
			if !mgr.Accept(context.Background(), core.Signal{Fingerprint: fp, Severity: core.SeverityWarn}) {
				t.Fatalf("expected %s accepted", fp)
			}
		}

		// Inserting fp-07 hits cap=6 -> target=3 -> evicts oldest 3 (fp-01, fp-02, fp-03),
		// retains newest 3 (fp-04, fp-05, fp-06) + adds fp-07!
		curTS = baseTS.Add(7 * time.Second)
		if !mgr.Accept(context.Background(), core.Signal{Fingerprint: "fp-07", Severity: core.SeverityWarn}) {
			t.Fatal("expected fp-07 accepted")
		}

		mgr.mu.RLock()
		for _, evicted := range []string{"fp-01", "fp-02", "fp-03"} {
			if _, stillPresent := mgr.lastSeen[evicted]; stillPresent {
				t.Errorf("expected oldest entry %s evicted, but still in lastSeen", evicted)
			}
		}
		for _, retained := range []string{"fp-04", "fp-05", "fp-06", "fp-07"} {
			if _, ok := mgr.lastSeen[retained]; !ok {
				t.Errorf("expected newest entry %s retained in lastSeen, but it was evicted", retained)
			}
		}
		mgr.mu.RUnlock()
	})
}
