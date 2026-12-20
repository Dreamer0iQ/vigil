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
	"strconv"
	"strings"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
)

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

	// Sample 1: 500 MB avail
	writeFiles("cpu 100 0 50 800 50 0 0 0 0 0\n", 512000, "some avg10=2.00 avg60=1.00 avg300=0.50 total=10\nfull avg10=0.00 avg60=0.00 total=0\n")
	if _, err := sc.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Sample 2 (+1 min): 400 MB avail -> leak ~100 MB/min
	now = now.Add(time.Minute)
	writeFiles("cpu 200 0 100 1000 100 0 0 0 0 0\n", 409600, "some avg10=45.00 avg60=20.00 avg300=5.00 total=100\nfull avg10=10.00 avg60=5.00 total=20\n")
	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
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

	// Protected PID (sshd) must NOT be frozen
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
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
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

