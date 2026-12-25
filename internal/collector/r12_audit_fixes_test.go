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
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestExposureSkipsSelfPIDActiveProbing(t *testing.T) {
	var hits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	procRoot := t.TempDir()
	selfPID := os.Getpid()
	writeSyntheticProcListener(t, procRoot, port, selfPID, "99001", "vigil", "/usr/local/bin/vigil")

	ec := NewExposureCollector("hub-test", time.Minute)
	ec.procRoot = procRoot

	if _, err := ec.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 active probe connections against self PID %d, got %d", selfPID, hits.Load())
	}
	foundPort := false
	for _, p := range ec.LatestPorts() {
		if p.Port == port && p.PID == selfPID {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatalf("expected self PID listening port %d retained in LatestPorts()", port)
	}
}

func TestExposureAuthGatedProxySkipsHTTPProbe(t *testing.T) {
	var httpGetHits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				req := string(buf[:n])
				switch {
				case strings.HasPrefix(req, "CONNECT "):
					_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"))
				case strings.HasPrefix(req, "GET "):
					httpGetHits.Add(1)
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nSECRET=123"))
				}
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	open, ssrf, gated, _ := checkOpenProxyDetailed(context.Background(), "127.0.0.1", port)
	if open || ssrf || !gated {
		t.Fatalf("expected authGated=true on HTTP 407 proxy, got open=%v ssrf=%v gated=%v", open, ssrf, gated)
	}

	procRoot := t.TempDir()
	writeSyntheticProcListener(t, procRoot, port, 77777, "99002", "tinyproxy", "/usr/bin/tinyproxy")
	ec := NewExposureCollector("msk-test", time.Minute)
	ec.procRoot = procRoot

	if _, err := ec.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if httpGetHits.Load() != 0 {
		t.Fatalf("expected ProbeHTTPExposure skipped on 407 auth-gated proxy, got %d GET probes", httpGetHits.Load())
	}
}

func TestProbeHTTPExposureBannerPeekUserAgentAndTLSPort8445(t *testing.T) {
	if !isKnownTLSPort(8445) {
		t.Fatalf("expected port 8445 in isKnownTLSPort")
	}

	// 1. Banner-on-connect non-HTTP TCP service (like OBSIDIAN-86) must not receive HTTP requests.
	var receivedBytes atomic.Int32
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("OBSIDIAN-86 Transcript Checker v1.0\nBEGIN TRANSCRIPT\n"))
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				buf := make([]byte, 64)
				if n, _ := conn.Read(buf); n > 0 {
					receivedBytes.Add(int32(n))
				}
			}(c)
		}
	}()
	rawPort := rawLn.Addr().(*net.TCPAddr).Port
	if findings := ProbeHTTPExposure(context.Background(), "127.0.0.1", rawPort); len(findings) != 0 {
		t.Fatalf("expected no HTTP findings on raw TCP banner service, got %v", findings)
	}
	if receivedBytes.Load() != 0 {
		t.Fatalf("expected 0 HTTP bytes sent to non-HTTP banner service, got %d", receivedBytes.Load())
	}

	// 2. Normal HTTP server must receive User-Agent: vigil-self-probe.
	var sawUA atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == selfProbeUserAgent {
			sawUA.Store(true)
		}
		if r.URL.Path == "/.env" {
			_, _ = w.Write([]byte("DB_PASS=secret\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	findings := ProbeHTTPExposure(context.Background(), host, port)
	if !sawUA.Load() {
		t.Fatalf("expected ProbeHTTPExposure to send User-Agent: %s", selfProbeUserAgent)
	}
	if len(findings) == 0 {
		t.Fatalf("expected exposed /.env finding from HTTP test server")
	}
}

func TestSummarizeFirewallDockerChains(t *testing.T) {
	nftSample := `table ip nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local counter packets 10 bytes 600 jump DOCKER
		iifname "docker0" counter accept
		oifname "br-1234" masquerade
	}
	chain DOCKER {
		iifname "docker0" counter packets 0 bytes 0 return
		iifname != "docker0" tcp dport 8080 counter dnat to 172.17.0.2:8080
	}
}
table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
	}
	chain DOCKER-USER {
		ip saddr 198.51.100.5 drop
	}
	chain DOCKER-ISOLATION-STAGE-1 {
		iifname "docker0" oifname != "docker0" counter jump DOCKER-ISOLATION-STAGE-2
		counter return
	}
}`
	got := summarizeNftRuleset(nftSample)
	if !strings.Contains(got, "tcp dport 22 accept") {
		t.Fatalf("expected INPUT rules preserved verbatim:\n%s", got)
	}
	if !strings.Contains(got, "ip saddr 198.51.100.5 drop") {
		t.Fatalf("expected DOCKER-USER rules preserved verbatim:\n%s", got)
	}
	if !strings.Contains(got, "Docker NAT/bridge rules omitted") {
		t.Fatalf("expected Docker boilerplate chains summarized:\n%s", got)
	}
	if strings.Contains(got, "dnat to 172.17.0.2:8080") || strings.Contains(got, "DOCKER-ISOLATION-STAGE-2") {
		t.Fatalf("expected Docker NAT/isolation rule bodies omitted:\n%s", got)
	}
}

func TestAuditPersistenceSkipsSelfPIDAndSelfExe(t *testing.T) {
	procRoot := t.TempDir()
	selfPID := os.Getpid()
	selfExe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}

	// Self PID pointing to /dev/shm/vigil -> skipped.
	selfDir := filepath.Join(procRoot, strconv.Itoa(selfPID))
	if err := os.MkdirAll(selfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/dev/shm/vigil-run/vigil", filepath.Join(selfDir, "exe"))

	// Helper child PID pointing to exact same executable inode as /proc/self/exe -> skipped.
	sameExeDir := filepath.Join(procRoot, "88881")
	if err := os.MkdirAll(sameExeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(selfExe, filepath.Join(sameExeDir, "exe"))

	// Unrelated external binary in /dev/shm -> still flagged CRITICAL!
	evilDir := filepath.Join(procRoot, "88882")
	if err := os.MkdirAll(evilDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/dev/shm/evil-implant", filepath.Join(evilDir, "exe"))

	ic := NewIntrusionCollector("msk-node-1", time.Minute, nil, nil, nil)
	ic.procRoot = procRoot
	ic.persistenceGlobs = []string{}

	findings := ic.AuditPersistence()
	var sawEvil, sawSelf bool
	for _, f := range findings {
		if f.Rule == "suspicious_exec_path" {
			if strings.Contains(f.File, "evil-implant") {
				sawEvil = true
			}
			if strings.Contains(f.File, "vigil-run/vigil") {
				sawSelf = true
			}
		}
	}
	if sawSelf {
		t.Fatalf("expected self PID /dev/shm/vigil-run/vigil skipped, got findings=%+v", findings)
	}
	if !sawEvil {
		t.Fatalf("expected external /dev/shm/evil-implant flagged, got findings=%+v", findings)
	}
}

func TestIntrusionSetConfigDirCanaryReadWriteCertAndDedup(t *testing.T) {
	customDir := t.TempDir()
	cfgDir := filepath.Join(customDir, "etc")
	dataDir := filepath.Join(customDir, "data")
	tlsDir := filepath.Join(dataDir, "tls")
	keyDir := filepath.Join(dataDir, "keys")
	for _, d := range []string{cfgDir, tlsDir, keyDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	ic := NewIntrusionCollector("hub-de-1", time.Minute, nil, nil, nil)
	ic.SetConfigDir(cfgDir)
	ic.SetDataDir(dataDir)
	ic.SetAutoFreeze(true)

	var frozenPID int
	ic.SetFreezePIDFunc(func(pid int) error {
		frozenPID = pid
		return nil
	})
	var maydayCalls int
	ic.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		maydayCalls++
	})

	// 1. Custom config dir must be in watched paths.
	paths := ic.candidateCanaryWatchPaths()
	foundCfgDir := false
	for _, p := range paths {
		if p == cfgDir {
			foundCfgDir = true
		}
	}
	if !foundCfgDir {
		t.Fatalf("expected custom config dir %s in watched paths: %v", cfgDir, paths)
	}

	// 2. Read-only open of public ca.crt is ignored by fanotify.
	caCert := filepath.Join(tlsDir, "ca.crt")
	now := time.Now()
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", caCert, fanOpen, 5555, 1, now); !ig {
		t.Fatalf("expected fanotify read-only open of public %s ignored", caCert)
	}
	// Modifying ca.crt is NOT ignored, and title says "TLS cert modified" (not "TLS key").
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", caCert, fanModify, 5555, 1, now); ig {
		t.Fatalf("expected fanotify modify of %s NOT ignored", caCert)
	}
	certSig := ic.CheckCanaryEventWithAccess(caCert, 5555, "evil", true)
	if !strings.Contains(certSig.Title, "TLS cert modified") || strings.Contains(certSig.Title, "TLS key") {
		t.Fatalf("unexpected title for public cert modify: %q", certSig.Title)
	}
	if maydayCalls != 1 {
		t.Fatalf("expected mayday callback on cert modify, calls=%d", maydayCalls)
	}

	// 3. Fanotify uses kernel PID attribution ONLY: SuppressSelfWrite MUST NOT suppress an external PID,
	// while evPID == selfPID IS suppressed.
	cfgFile := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("role: hub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ic.SuppressSelfWrite(cfgFile, 5*time.Second)
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", cfgFile, fanModify, 5555, 1, time.Now()); ig {
		t.Fatalf("expected fanotify NOT to suppress external PID 5555 during SuppressSelfWrite window")
	}
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", cfgFile, fanModify, 1, 1, time.Now()); !ig {
		t.Fatalf("expected fanotify to suppress selfPID")
	}

	// 4a. Read-only open of secret-FREE config.yaml downgrades to SeverityInfo, ForceImmediate=false,
	// coalesced fingerprint without :pid, does NOT auto-freeze, and does NOT fire onMayday.
	frozenPID = 0
	maydayBefore := maydayCalls
	readSig1 := ic.CheckCanaryEventWithAccess(cfgFile, 2251196, "python3", false)
	readSig2 := ic.CheckCanaryEventWithAccess(cfgFile, 2251764, "python3", false)
	if readSig1.Severity != core.SeverityInfo || readSig1.ForceImmediate {
		t.Fatalf("expected SeverityInfo ForceImmediate=false on secret-free config.yaml read, got sev=%s force=%v", readSig1.Severity, readSig1.ForceImmediate)
	}
	if readSig1.Fingerprint != readSig2.Fingerprint || strings.Contains(readSig1.Fingerprint, "2251196") {
		t.Fatalf("expected coalesced config read fingerprint without PID, got %q vs %q", readSig1.Fingerprint, readSig2.Fingerprint)
	}
	if frozenPID != 0 || maydayCalls != maydayBefore {
		t.Fatalf("expected no auto-freeze and no critical onMayday for secret-free config.yaml read, frozen=%d calls=%d", frozenPID, maydayCalls-maydayBefore)
	}

	// 4b. Read-only open of config.yaml containing plaintext secrets MUST fire CRITICAL MAYDAY,
	// ForceImmediate=true, Auto-Freeze, and onMayday!
	if err := os.WriteFile(cfgFile, []byte("role: hub\nprovider:\n  api_key: sk-secret-live-key-12345678901234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	frozenPID = 0
	maydayBefore = maydayCalls
	secretCfgSig := ic.CheckCanaryEventWithAccess(cfgFile, 2251999, "cat", false)
	if secretCfgSig.Severity != core.SeverityCritical || !secretCfgSig.ForceImmediate {
		t.Fatalf("expected CRITICAL ForceImmediate MAYDAY on secret-bearing config.yaml read, got sev=%s force=%v", secretCfgSig.Severity, secretCfgSig.ForceImmediate)
	}
	if frozenPID != 2251999 || maydayCalls != maydayBefore+1 {
		t.Fatalf("expected auto-freeze + onMayday on secret-bearing config.yaml read, frozen=%d calls=%d", frozenPID, maydayCalls-maydayBefore)
	}

	// 5. Read-only open of vigil.env, ephemeral_web_token, and private keys MUST stay CRITICAL + ForceImmediate + onMayday!
	for _, secret := range []string{
		filepath.Join(cfgDir, "vigil.env"),
		filepath.Join(dataDir, "ephemeral_web_token"),
		filepath.Join(keyDir, "node.key"),
		filepath.Join(tlsDir, "hub.key"),
	} {
		before := maydayCalls
		sig := ic.CheckCanaryEventWithAccess(secret, 6666, "cat", false)
		if sig.Severity != core.SeverityCritical || !sig.ForceImmediate || maydayCalls != before+1 {
			t.Fatalf("expected CRITICAL ForceImmediate MAYDAY on read of %s, got sev=%s force=%v calls=%d", secret, sig.Severity, sig.ForceImmediate, maydayCalls-before)
		}
	}

	// 6. sedXXXXXX temp sibling is recognized as benign atomic temp in config dir (NEVER in keys dir),
	// and inotify suppresses it ONLY while an active SuppressSelfWrite covers that directory.
	sedCfg := filepath.Join(cfgDir, "sedL0vNb1")
	if !ic.isBenignAtomicTempPath(sedCfg) {
		t.Fatalf("expected sedL0vNb1 in config dir classified as atomic temp")
	}
	if ic.isBenignAtomicTempPath(filepath.Join(keyDir, "sedL0vNb1")) {
		t.Fatalf("expected sedL0vNb1 in keys dir NEVER classified as benign atomic temp")
	}
	// Active SuppressSelfWrite on cfgFile suppresses sedXXXXXX in cfgDir:
	if !ic.shouldIgnoreInotifyEvent(sedCfg, syscall.IN_CREATE|syscall.IN_MODIFY, false, time.Now()) {
		t.Fatalf("expected sedL0vNb1 suppressed during active SuppressSelfWrite")
	}
	// Expired/absent SuppressSelfWrite MUST NOT suppress sedXXXXXX:
	if ic.shouldIgnoreInotifyEvent(sedCfg, syscall.IN_CREATE|syscall.IN_MODIFY, false, time.Now().Add(10*time.Second)) {
		t.Fatalf("expected sedL0vNb1 NOT suppressed after SuppressSelfWrite expires")
	}

	// 7. Aux-inotify PID 0 event suppressed within 2s of fanotify alert on same path/dir,
	// while sensitive vigil.env is NOT suppressed by an unrelated config.yaml fanotify alert.
	t0 := time.Now().Add(10 * time.Second)
	ic.recordFanotifyEvent(cfgFile, t0)
	if !ic.shouldIgnoreInotifyEvent(cfgFile, syscall.IN_MOVED_TO, true, t0.Add(500*time.Millisecond)) {
		t.Fatalf("expected aux-inotify duplicate on config.yaml suppressed within 2s")
	}
	if ic.shouldIgnoreInotifyEvent(filepath.Join(cfgDir, "vigil.env"), syscall.IN_DELETE, true, t0.Add(500*time.Millisecond)) {
		t.Fatalf("expected aux-inotify DELETE on vigil.env NOT suppressed by config.yaml fanotify event")
	}
	if ic.shouldIgnoreInotifyEvent(cfgFile, syscall.IN_MOVED_TO, true, t0.Add(3*time.Second)) {
		t.Fatalf("expected aux-inotify event after 2s window NOT suppressed")
	}
}

func TestDDOSPathTraversalSlidingWindowPatternsAndCDNHandling(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.TrustedProxies = []string{"192.0.2.50"}
	g := policy.NewGuard(cfg)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })

	dc := NewDDOSLogsCollector("msk-node-1", time.Minute, g, nil, nil)
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// 1. Verify all new traversal patterns are detected, while bare %5c without traversal is NOT.
	for _, uri := range []string{
		`/static/..\windows\win.ini`,
		`/static/..%5cetc/passwd`,
		`/static/.%2e%5cetc/passwd`,
		`/static/%2e.%5cetc/passwd`,
		`/static/%252e%252e/etc/passwd`,
		`/static/.%2e/etc/passwd`,
		`/static/%2e./etc/passwd`,
		`/api/files/..`,
		`/api/files/..?x=1`,
	} {
		if !isPathTraversalURI(uri) {
			t.Errorf("isPathTraversalURI(%q) = false, want true", uri)
		}
	}
	for _, safeURI := range []string{
		`/search?q=DOMAIN%5Cuser`,
		`/api/login?user=CORP%5calice`,
		`/files/foo%5cbar`,
		`/assets/app.v1.2.js`,
	} {
		if isPathTraversalURI(safeURI) {
			t.Errorf("isPathTraversalURI(%q) = true, want false", safeURI)
		}
	}
	if safeSigs := dc.AnalyzeAccessLogLines([]string{
		`198.51.100.39 - - [24/Dec/2026:12:00:00 +0000] "GET /search?q=DOMAIN%5Cuser HTTP/1.1" 200 1024`,
	}, t0); len(safeSigs) != 0 {
		t.Fatalf("expected 0 signals for benign 200 OK URL containing bare %%5C, got %+v", safeSigs)
	}

	// 2. Sliding window across 3 ticks (4 + 4 + 4 = 12 hits within 5m -> escalates info -> warn).
	mkLine := func(ip, uri string, status, bytes int) string {
		return fmt.Sprintf(`%s - - [24/Dec/2026:12:00:00 +0000] "GET %s HTTP/1.1" %d %d`, ip, uri, status, bytes)
	}
	batch := []string{
		mkLine("198.51.100.30", "/static/%252e%252e/etc/passwd", 404, 120),
		mkLine("198.51.100.30", "/static/.%2e/etc/passwd", 404, 120),
		mkLine("198.51.100.30", "/static/%2e./etc/passwd", 404, 120),
		mkLine("198.51.100.30", "/api/files/..", 404, 120),
	}
	s1 := dc.AnalyzeAccessLogLines(batch, t0)
	if len(s1) != 1 || s1[0].Severity != core.SeverityInfo || s1[0].ForceImmediate {
		t.Fatalf("tick 1 (4 hits): want info/!ForceImmediate, got %+v", s1)
	}
	_ = dc.AnalyzeAccessLogLines(batch, t0.Add(1*time.Minute))
	s3 := dc.AnalyzeAccessLogLines(batch, t0.Add(2*time.Minute))
	if len(s3) != 1 || s3[0].Severity != core.SeverityWarn {
		t.Fatalf("tick 3 (12 hits in 5m window): want warn, got %+v", s3)
	}

	// 3. 204 and 200 with 0 bytes must NOT count as successHits; non-zero 200 sets ForceImmediate=true!
	sZero := dc.AnalyzeAccessLogLines([]string{
		mkLine("198.51.100.31", "/static/../etc/passwd", 204, 0),
		mkLine("198.51.100.31", "/static/../etc/passwd", 200, 0),
	}, t0)
	if len(sZero) != 1 || sZero[0].Severity != core.SeverityInfo || sZero[0].ForceImmediate {
		t.Fatalf("expected 204 and 0-byte 200 NOT to trigger successHits, got %+v", sZero)
	}
	sHit := dc.AnalyzeAccessLogLines([]string{
		mkLine("198.51.100.31", "/static/../etc/passwd", 200, 512),
	}, t0.Add(10*time.Second))
	if len(sHit) != 1 || sHit[0].Severity != core.SeverityHigh || !sHit[0].ForceImmediate {
		t.Fatalf("expected non-zero 200 traversal to trigger High + ForceImmediate, got %+v", sHit)
	}

	// 4. Cloudflare edge IP without real-IP header must NOT emit attack signal blaming Cloudflare;
	// instead emits a single SeverityWarn cdn_realip_misconfig alert.
	var cfLines []string
	for i := 0; i < 35; i++ {
		cfLines = append(cfLines, mkLine("104.23.229.56", "/admin", 403, 128))
	}
	cfLines = append(cfLines, mkLine("104.23.229.56", "/../etc/passwd", 404, 128))
	cfSigs := dc.AnalyzeAccessLogLines(cfLines, t0)
	if len(cfSigs) != 1 || cfSigs[0].Fingerprint != "cdn_realip_misconfig:msk-node-1" || cfSigs[0].Severity != core.SeverityWarn {
		t.Fatalf("expected only SeverityWarn cdn_realip_misconfig for Cloudflare IP, got %+v", cfSigs)
	}

	// 5. Caddy JSON with Cloudflare client_ip + CF-Connecting-IP attributes to the real attacker IP.
	caddyLine := `{"request":{"client_ip":"104.23.229.56","uri":"/static/../etc/passwd","headers":{"Cf-Connecting-Ip":["203.0.113.88"]}},"status":200,"size":1024}`
	caddySigs := dc.AnalyzeAccessLogLines([]string{caddyLine}, t0)
	if len(caddySigs) != 1 || caddySigs[0].Fingerprint != "path_traversal:msk-node-1:203.0.113.88" || !caddySigs[0].ForceImmediate {
		t.Fatalf("expected real client IP 203.0.113.88 extracted from Caddy CF-Connecting-IP header, got %+v", caddySigs)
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

func TestSurvivalGNUDfDiskPctPSIAvg60AndSplitFingerprints(t *testing.T) {
	// 1. GNU df contract: used = Total - Free, pct = used / (used + Avail) * 100.
	best, ok := collectWorstDiskMount(
		[]string{"/"},
		nil,
		func(path string) (StatfsResult, error) {
			// 100 GiB total, 55 GiB Bfree (5 GiB root-reserved), 50 GiB Bavail => used=45 GiB, 45/(45+50)=47.37%
			return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 55 << 30, AvailBytes: 50 << 30}, nil
		},
	)
	if !ok || best.diskPct != 47.37 {
		t.Fatalf("expected GNU df diskPct=47.37, got ok=%v pct=%.2f", ok, best.diskPct)
	}

	// 2. Idle shared-VPS 10s IO PSI spike (low Load1/NProc, low Avg60) stays SurvivalOK.
	idleSpike := core.SurvivalMetrics{
		NodeID:        "hub-de-1",
		MemTotalBytes: 16 << 30,
		MemAvailBytes: 9 << 30,
		DiskPct:       45.5,
		NProc:         6,
		Load1:         0.35,
		PSI: core.PSISet{
			IO: core.PSIStats{SomeAvg10: 45, FullAvg10: 35, SomeAvg60: 8, FullAvg60: 4},
		},
	}
	if got := ComputeSurvivalStatus(idleSpike); got != core.SurvivalOK {
		t.Fatalf("expected idle VPS brief 10s PSI IO spike to stay OK, got %s", got)
	}

	// Sustained Avg60 IO stall triggers pressure/critical.
	sustained := idleSpike
	sustained.PSI.IO.FullAvg60 = 12
	if got := ComputeSurvivalStatus(sustained); got != core.SurvivalPressure {
		t.Fatalf("expected sustained FullAvg60=12 -> pressure, got %s", got)
	}
	sustained.PSI.IO.FullAvg60 = 32
	if got := ComputeSurvivalStatus(sustained); got != core.SurvivalCritical {
		t.Fatalf("expected sustained FullAvg60=32 -> critical, got %s", got)
	}

	// 3. Split fingerprints per resource: concurrent critical Disk + critical OOM get distinct
	// fingerprints (survival:<node>:disk:<mount> vs survival:<node>:oom) so Disk critical NEVER suppresses OOM!
	mgr := NewManager(nil, nil, 10*time.Minute)
	diskCrit := buildSurvivalSignals(core.SurvivalMetrics{
		NodeID:  "hub-de-1",
		Status:  core.SurvivalCritical,
		DiskPct: 96,
	}, "/var")
	if len(diskCrit) != 1 || diskCrit[0].Fingerprint != "survival:hub-de-1:disk:/var" {
		t.Fatalf("expected disk fingerprint survival:hub-de-1:disk:/var, got %+v", diskCrit)
	}
	if !mgr.Accept(context.Background(), diskCrit[0]) {
		t.Fatalf("expected initial disk critical accepted")
	}

	bothCrit := buildSurvivalSignals(core.SurvivalMetrics{
		NodeID:         "hub-de-1",
		Status:         core.SurvivalCritical,
		DiskPct:        96,
		OOMKillsRecent: 2,
	}, "/var")
	var gotOOM, gotDisk bool
	for _, s := range bothCrit {
		switch s.Fingerprint {
		case "survival:hub-de-1:oom":
			gotOOM = true
			if !mgr.Accept(context.Background(), s) {
				t.Fatalf("CRITICAL BUG: OOM critical suppressed while Disk critical is already open!")
			}
		case "survival:hub-de-1:disk:/var":
			gotDisk = true
			if mgr.Accept(context.Background(), s) {
				t.Fatalf("expected duplicate unchanged Disk critical to remain deduplicated")
			}
		}
	}
	if !gotOOM || !gotDisk {
		t.Fatalf("expected both :oom and :disk:/var signals, got %+v", bothCrit)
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
