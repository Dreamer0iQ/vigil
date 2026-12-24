package collector

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestIsSensitiveEnvFileAndAuditIsolationSkipsTemplates(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{".env", true},
		{".ENV", true},
		{".env.local", true},
		{".env.prod", true},
		{".env.production", true},
		{".env.staging", true},
		{".env.bak", true},
		{".env.old", true},
		{".env.live", true},
		// Never skip when an explicit sensitive environment token is present (#76 #15).
		{".env.default.local", true},
		{".env.example.local", true},
		{".env.mock-api.prod", true},
		{".env.prod.example", true},
		{".env.Template.Local", true},
		{".env.staging.sample", true},
		{".env.secret.template", true},
		{".env.live.dist", true},
		// Pure template/example/mock/dist/schema/default files are skipped.
		{".env.example", false},
		{".env.EXAMPLE", false},
		{".env.mock.example", false},
		{".env.sample", false},
		{".env.template", false},
		{".env.tmpl", false},
		{".env.dist", false},
		{".env.mock", false},
		{".env.schema", false},
		{".env.default", false},
		{".env.defaults", false},
		{".env.app-example", false},
		{".env.app_template", false},
		{"config.yaml", false},
		{"env.example", false},
	}
	for _, tc := range cases {
		if got := isSensitiveEnvFile(tc.name); got != tc.want {
			t.Errorf("isSensitiveEnvFile(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}

	root := t.TempDir()
	mustWrite := func(rel string, perm os.FileMode) string {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("SECRET=value\n"), perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, perm); err != nil {
			t.Fatal(err)
		}
		return full
	}

	// Templates/examples that must NOT be flagged even when 0644.
	for _, rel := range []string{
		"agency/.env.example",
		"auditon/.env.example",
		"auditon/.env.mock.example",
		"auditon/.env.SAMPLE",
		"auditon/.env.template",
		"auditon/.env.dist",
		"auditon/.env.schema",
		"auditon/.env.default",
	} {
		mustWrite(rel, 0o644)
	}

	// Real .env files that MUST be flagged at SeverityHigh when 0644.
	wantFlagged := make(map[string]bool)
	for _, rel := range []string{
		"agency/.env",
		"agency/.env.local",
		"agency/.env.prod",
		"agency/.env.production",
		"agency/.env.staging",
		"agency/.env.bak",
		"agency/.env.old",
		"agency/.env.default.local",
		"zzz_sibling/.env",
	} {
		wantFlagged[mustWrite(rel, 0o644)] = false
	}

	// Heavy node_modules directory (>2100 files) must be skipped so zzz_sibling/.env is still scanned!
	nmDir := filepath.Join(root, "aaa_app", "node_modules")
	if err := os.MkdirAll(nmDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2100; i++ {
		if err := os.WriteFile(filepath.Join(nmDir, fmt.Sprintf("f%04d.js", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Private 0600 .env AND symlink pointing to a private 0600 file must NOT be flagged.
	privEnv := mustWrite("private/.env", 0o600)
	symDir := filepath.Join(root, "symapp")
	if err := os.MkdirAll(symDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(privEnv, filepath.Join(symDir, ".env")); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-env", time.Minute, nil, nil, nil)
	ic.envRoots = []string{root}

	findings := ic.AuditIsolation()
	for _, f := range findings {
		if f.Rule != "world_readable_env" {
			continue
		}
		if f.Severity != core.SeverityHigh {
			t.Errorf("expected SeverityHigh for %s, got %s", f.File, f.Severity)
		}
		if _, ok := wantFlagged[f.File]; !ok {
			t.Errorf("unexpected world_readable_env finding: %+v", f)
		} else {
			wantFlagged[f.File] = true
		}
	}
	for path, seen := range wantFlagged {
		if !seen {
			t.Errorf("expected real env file %s to be flagged, but it was missing", path)
		}
	}
}

func TestAuditPersistenceSkipsRootDeletedArtifactIncludesCommMemfdAndNewFile(t *testing.T) {
	procDir := t.TempDir()
	cronDir := t.TempDir()

	mkProc := func(pid, exeTarget, comm string) {
		t.Helper()
		dir := filepath.Join(procDir, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exeTarget, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		if comm != "" {
			if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Invalid / root mount artifacts that must be ignored.
	mkProc("432", "/ (deleted)", "systemd-udevd")
	mkProc("433", " (deleted)", "weirdproc")
	mkProc("434", "// (deleted)", "weirdproc2")

	// Legitimate deleted binaries that must be flagged with comm included.
	mkProc("500", "/usr/sbin/nginx (deleted)", "nginx")
	mkProc("501", "/opt/app/worker (deleted)", "")

	// Suspicious /tmp and /memfd: binaries must be flagged as critical suspicious_exec_path.
	mkProc("502", "/tmp/evilbin", "evilbin")
	mkProc("503", "/memfd:fileless (deleted)", "memproc")

	// Baseline cron file before pass 1.
	if err := os.WriteFile(filepath.Join(cronDir, "existing"), []byte("* * * * * root true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-proc", time.Minute, nil, nil, nil)
	ic.procRoot = procDir
	ic.persistenceGlobs = []string{filepath.Join(cronDir, "*")}

	findings := ic.AuditPersistence()

	var deleted []AuditFinding
	var sawTmp, sawMemfd bool
	for _, f := range findings {
		switch f.Rule {
		case "deleted_binary":
			deleted = append(deleted, f)
		case "suspicious_exec_path":
			if f.File == "/tmp/evilbin" && f.Severity == core.SeverityCritical {
				sawTmp = true
			}
			if f.File == "/memfd:fileless (deleted)" && f.Severity == core.SeverityCritical {
				sawMemfd = true
			}
		case "persistence_drift":
			t.Errorf("unexpected persistence_drift on baseline pass: %+v", f)
		}
	}

	if !sawTmp || !sawMemfd {
		t.Fatalf("expected critical suspicious_exec_path for /tmp and /memfd:, sawTmp=%v sawMemfd=%v findings=%+v", sawTmp, sawMemfd, findings)
	}
	if len(deleted) != 2 {
		t.Fatalf("expected exactly 2 deleted_binary findings, got %d: %+v", len(deleted), deleted)
	}

	byDetail := make(map[string]AuditFinding, len(deleted))
	for _, f := range deleted {
		byDetail[f.Detail] = f
	}
	wantNginx := "PID 500 (nginx) running deleted binary /usr/sbin/nginx (deleted)"
	if f, ok := byDetail[wantNginx]; !ok {
		t.Errorf("missing expected detail %q in %+v", wantNginx, deleted)
	} else if f.Severity != core.SeverityInfo {
		t.Errorf("expected SeverityInfo for system deleted_binary %q, got %s", wantNginx, f.Severity)
	}
	wantUnknown := "PID 501 (unknown) running deleted binary /opt/app/worker (deleted)"
	if f, ok := byDetail[wantUnknown]; !ok {
		t.Errorf("missing expected detail %q in %+v", wantUnknown, deleted)
	} else if f.Severity != core.SeverityHigh {
		t.Errorf("expected SeverityHigh for non-system deleted_binary %q, got %s", wantUnknown, f.Severity)
	}

	// Pass 2: dropping a new persistence file after baseline MUST emit persistence_drift.
	backdoor := filepath.Join(cronDir, "backdoor")
	if err := os.WriteFile(backdoor, []byte("* * * * * root /tmp/evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings2 := ic.AuditPersistence()
	var sawNewFile bool
	for _, f := range findings2 {
		if f.Rule == "persistence_drift" && f.File == backdoor && strings.Contains(f.Detail, "new persistence file") {
			sawNewFile = true
		}
	}
	if !sawNewFile {
		t.Fatalf("expected persistence_drift for newly created file %s, got %+v", backdoor, findings2)
	}
}

func TestCanaryPathBoundaryAndFileIdentity(t *testing.T) {
	if !isVigilConfigPath("/etc/vigil") || !isVigilConfigPath("/etc/vigil/node.key") {
		t.Fatalf("expected /etc/vigil paths to match isVigilConfigPath")
	}
	if isVigilConfigPath("/etc/vigilant/config.yaml") || isVigilConfigPath("/tmp/etc/vigil/x") || isVigilConfigPath("") {
		t.Fatalf("expected non-/etc/vigil paths not to match isVigilConfigPath")
	}

	// Same (dev, ino) via hardlink matches; replaced binary at same path does NOT match.
	dir := t.TempDir()
	binA := filepath.Join(dir, "vigil")
	binLink := filepath.Join(dir, "vigil.link")
	binTmp := filepath.Join(dir, "vigil.trojan")
	if err := os.WriteFile(binA, []byte("original"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(binA, binLink); err != nil {
		t.Fatal(err)
	}
	if !sameFileIdentity(binA, binLink) {
		t.Fatalf("expected sameFileIdentity=true for hardlinked file")
	}
	// Replace binA atomically with a new inode (simulating binary replacement at same path).
	if err := os.WriteFile(binTmp, []byte("trojan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(binTmp, binA); err != nil {
		t.Fatal(err)
	}
	if sameFileIdentity(binA, binLink) {
		t.Fatalf("expected sameFileIdentity=false after atomic binary replacement at same path")
	}
}

func TestAuditSystemdUnitSuppressesStockUserRootOnly(t *testing.T) {
	// 1. Direct vendor paths under /lib/systemd/system and /usr/lib/systemd/system, plus exact vigil.service, suppress User=root.
	for _, p := range []string{
		"/lib/systemd/system/ModemManager.service",
		"/usr/lib/systemd/system/unlisted-vendor.service",
		"/etc/systemd/system/vigil.service",
	} {
		if fs := AuditSystemdUnit(p, "[Service]\nUser=root\n"); len(fs) != 0 {
			t.Errorf("expected 0 findings for vendor/vigil path %s, got %+v", p, fs)
		}
	}

	// 2. Vendor unit with bad WorkingDirectory must STILL trigger systemd_bad_workdir.
	fsBadDir := AuditSystemdUnit(
		"/lib/systemd/system/ModemManager.service",
		"[Service]\nUser=root\nWorkingDirectory=/\n",
	)
	if len(fsBadDir) != 1 || fsBadDir[0].Rule != "systemd_bad_workdir" {
		t.Fatalf("expected only systemd_bad_workdir for vendor unit with WorkingDirectory=/, got %+v", fsBadDir)
	}

	// 3. Regular attacker files in /etc/systemd/system matching old wildcard names MUST be flagged (including User=0).
	for _, tc := range []struct {
		path    string
		content string
	}{
		{"/etc/systemd/system/systemd-backdoor.service", "[Service]\nUser=root\n"},
		{"/etc/systemd/system/cloud-evil.service", "[Service]\nUser=0\n"},
		{"/etc/systemd/system/ssh.service", "[Service]\nUser=root\n"},
	} {
		fs := AuditSystemdUnit(tc.path, tc.content)
		if len(fs) != 1 || fs[0].Rule != "systemd_user_root" {
			t.Errorf("expected systemd_user_root for spoofed unit %s, got %+v", tc.path, fs)
		}
	}

	// 4. Symlink pointing into /lib/systemd/system or /usr/lib/systemd/system suppresses User=root.
	linkDir := t.TempDir()
	libLink := filepath.Join(linkDir, "dbus-org.freedesktop.ModemManager1.service")
	if err := os.Symlink("/lib/systemd/system/ModemManager.service", libLink); err != nil {
		t.Fatal(err)
	}
	if fs := AuditSystemdUnit(libLink, "[Service]\nUser=root\n"); len(fs) != 0 {
		t.Errorf("expected symlink to /lib/systemd/system to suppress User=root, got %+v", fs)
	}
	usrLibLink := filepath.Join(linkDir, "alias-usrlib.service")
	if err := os.Symlink("/usr/lib/systemd/system/unlisted-vendor.service", usrLibLink); err != nil {
		t.Fatal(err)
	}
	if fs := AuditSystemdUnit(usrLibLink, "[Service]\nUser=root\n"); len(fs) != 0 {
		t.Errorf("expected symlink to /usr/lib/systemd/system to suppress User=root, got %+v", fs)
	}

	// 5. End-to-end AuditPostDeployDirs with simulated vendor dir symlink + custom services + *.service.d/*.conf drop-in.
	etcDir := t.TempDir()
	vendorDir := t.TempDir()
	origPrefixes := append([]string(nil), vendorSystemdPrefixes...)
	vendorSystemdPrefixes = append(vendorSystemdPrefixes, vendorDir)
	t.Cleanup(func() { vendorSystemdPrefixes = origPrefixes })

	vendorUnit := filepath.Join(vendorDir, "vendor-daemon.service")
	if err := os.WriteFile(vendorUnit, []byte("[Service]\nUser=root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(vendorUnit, filepath.Join(etcDir, "dbus-org.freedesktop.ModemManager1.service")); err != nil {
		t.Fatal(err)
	}

	obsidianPath := filepath.Join(etcDir, "obsidian3-verify.service")
	if err := os.WriteFile(obsidianPath, []byte("[Service]\nUser=root\nWorkingDirectory=/root/obsidian\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	customPath := filepath.Join(etcDir, "my-app.service")
	if err := os.WriteFile(customPath, []byte("[Service]\nUser=0\nWorkingDirectory=/srv/my-app\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Drop-in override under *.service.d/*.conf must be scanned!
	dropInDir := filepath.Join(etcDir, "nginx.service.d")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "override.conf"), []byte("[Service]\nUser=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink to a non-vendor location with a spoofed name: AuditSystemdUnit must NOT
	// treat it as stock, while AuditPostDeployDirs must refuse to follow symlinks escaping etcDir.
	optDir := t.TempDir()
	optUnit := filepath.Join(optDir, "systemd-evil.service")
	if err := os.WriteFile(optUnit, []byte("[Service]\nUser=root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	evilLink := filepath.Join(etcDir, "systemd-evil.service")
	if err := os.Symlink(optUnit, evilLink); err != nil {
		t.Fatal(err)
	}
	if fs := AuditSystemdUnit(evilLink, "[Service]\nUser=root\n"); len(fs) != 1 || fs[0].Rule != "systemd_user_root" {
		t.Fatalf("expected AuditSystemdUnit to flag non-vendor symlink with spoofed name, got %+v", fs)
	}

	// Regular spoofed-name unit inside etcDir must STILL be audited and flagged.
	spoofRegular := filepath.Join(etcDir, "systemd-spoof.service")
	if err := os.WriteFile(spoofRegular, []byte("[Service]\nUser=root\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := AuditPostDeployDirs([]string{etcDir}, nil)
	got := make(map[string]bool)
	for _, f := range findings {
		got[f.Rule+":"+filepath.Base(f.File)] = true
	}

	if got["systemd_user_root:dbus-org.freedesktop.ModemManager1.service"] {
		t.Fatalf("vendor symlink should not emit systemd_user_root: %+v", findings)
	}
	if got["systemd_user_root:systemd-evil.service"] {
		t.Fatalf("symlink escaping systemd dir must be rejected by os.OpenRoot: %+v", findings)
	}
	for _, want := range []string{
		"systemd_user_root:obsidian3-verify.service",
		"systemd_bad_workdir:obsidian3-verify.service",
		"systemd_user_root:my-app.service",
		"systemd_user_root:override.conf",
		"systemd_user_root:systemd-spoof.service",
	} {
		if !got[want] {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}
}

func TestExposureProbeSafetyFanOutAndCGNAT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. probeDockerUnauth must NOT follow HTTP redirects.
	var targetHit atomic.Bool
	internalTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		_, _ = w.Write([]byte(`{"ApiVersion":"1.45"}`))
	}))
	defer internalTarget.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internalTarget.URL+"/version", http.StatusFound)
	}))
	defer redirectSrv.Close()

	rHost, rPortStr, _ := net.SplitHostPort(strings.TrimPrefix(redirectSrv.URL, "http://"))
	rPort, _ := strconv.Atoi(rPortStr)
	if probeDockerUnauth(ctx, rHost, rPort) || targetHit.Load() {
		t.Fatalf("probeDockerUnauth followed HTTP redirect (SSRF risk), targetHit=%v", targetHit.Load())
	}

	// 2. Normal reverse proxy returning 502 on both CONNECT and GET / must NOT be flagged as open proxy/SSRF.
	rpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rpLn.Close()
	go func() {
		for {
			c, err := rpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()
	if open, ssrf, _ := probeHTTPConnect(ctx, rpLn.Addr().String()); open || ssrf {
		t.Fatalf("expected reverse proxy returning 502 on GET / not to trigger CONNECT SSRF, got open=%v ssrf=%v", open, ssrf)
	}

	// 3. Multi-worker DetectProxyFanOut: master PID 41 listens on 443, worker PID 42 handles 25 inbound clients on 443.
	conns := []TCPConn{{PID: 41, State: tcpStateListen, LocalPort: 443}}
	for i := 1; i <= 25; i++ {
		conns = append(conns, TCPConn{
			PID:        42,
			State:      tcpStateEstablished,
			LocalPort:  443,
			RemoteAddr: fmt.Sprintf("198.51.100.%d", i),
		})
	}
	if fo := DetectProxyFanOut(conns, 20); len(fo) != 0 {
		t.Fatalf("expected multi-worker inbound traffic excluded from proxy fan-out, got %+v", fo)
	}

	// 4. CGNAT / Tailscale 100.64.0.0/10 is not public; probeTargetHost handles specific IPv4 and :: tcp6.
	if isPublicBind("100.64.0.1") || isPublicBind("100.100.100.100") {
		t.Fatalf("expected 100.64.0.0/10 CGNAT/Tailscale address not to be public")
	}
	if !isPublicBind("203.0.113.10") {
		t.Fatalf("expected 203.0.113.10 to be public")
	}
	if got := probeTargetHost("203.0.113.10", "tcp"); got != "203.0.113.10" {
		t.Fatalf("probeTargetHost specific IPv4 = %q, want 203.0.113.10", got)
	}
	if got := probeTargetHost("::", "tcp6"); got != "::1" {
		t.Fatalf("probeTargetHost :: tcp6 = %q, want ::1", got)
	}
	if got := probeTargetHost("0.0.0.0", "tcp"); got != "127.0.0.1" {
		t.Fatalf("probeTargetHost 0.0.0.0 tcp = %q, want 127.0.0.1", got)
	}
}

func TestSurvivalCollectorFirstSampleCPUDelta(t *testing.T) {
	// 1. Deterministic mock /proc/stat updated during initial bounded delay.
	procDir := t.TempDir()
	statPath := filepath.Join(procDir, "stat")
	// total=1000, idle=800, iowait=50, steal=0
	if err := os.WriteFile(statPath, []byte("cpu  100 0 50 800 50 0 0 0 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal: 1024000 kB\nMemAvailable: 900000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sc := NewSurvivalCollector("node-cpu", 10*time.Second, nil)
	sc.SetProcRoot(procDir)
	sc.SetInitialCPUDelay(40 * time.Millisecond)
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 1000, InodesFree: 900}, nil
	})

	go func() {
		time.Sleep(10 * time.Millisecond)
		// dt=100: dUser=50, dSys=25, dIdle=15, dIO=10, dSteal=0 -> active=(100-15-10)/100=75%, iowait=10%
		_ = os.WriteFile(statPath, []byte("cpu  150 0 75 815 60 0 0 0 0 0\n"), 0o644)
	}()

	if _, err := sc.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	m := sc.Latest()
	if m.CPUPct != 75.0 || m.IOWaitPct != 10.0 {
		t.Fatalf("expected first-sample CPU=75.0%% IOWait=10.0%%, got CPU=%.2f%% IOWait=%.2f%%", m.CPUPct, m.IOWaitPct)
	}

	// 2. Subsequent Collect must NOT sleep even if initialCPUDelay is large.
	sc.SetInitialCPUDelay(3 * time.Second)
	if err := os.WriteFile(statPath, []byte("cpu  170 0 85 885 60 0 0 0 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := sc.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("second Collect unexpectedly slept for %v", elapsed)
	}
	if sc.Latest().CPUPct != 30.0 {
		t.Fatalf("expected second-sample CPU=30.0%%, got %.2f%%", sc.Latest().CPUPct)
	}

	// 3. Context cancellation must abort the initial delay promptly.
	scCancel := NewSurvivalCollector("node-cancel", 10*time.Second, nil)
	scCancel.SetProcRoot(procDir)
	scCancel.SetInitialCPUDelay(3 * time.Second)
	scCancel.SetStatfsFunc(func(path string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 1000, InodesFree: 900}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	startCancel := time.Now()
	if _, err := scCancel.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(startCancel); elapsed > 500*time.Millisecond {
		t.Fatalf("Collect did not respect context cancellation, took %v", elapsed)
	}
}

func TestSurvivalTrendMinSpanPressureGateAndExt4ZeroAvail(t *testing.T) {
	// 1. 30s burst (4 samples, 10s apart) must NOT emit premature OOM/Disk ETA.
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	pts := []samplePoint{
		{ts: t0, memUsedMB: 100, diskUsedB: 10 << 30},
		{ts: t0.Add(10 * time.Second), memUsedMB: 140, diskUsedB: 11 << 30},
		{ts: t0.Add(20 * time.Second), memUsedMB: 180, diskUsedB: 12 << 30},
		{ts: t0.Add(30 * time.Second), memUsedMB: 220, diskUsedB: 13 << 30},
	}
	if ms, ds := computeLinearTrends(pts); ms != 0 || ds != 0 {
		t.Fatalf("expected 0 slopes for 30s span, got mem=%.2f disk=%.2f", ms, ds)
	}

	// 2. Pressure gate: short ETA on a healthy 60%-free host must remain OK.
	healthyWithETA := core.SurvivalMetrics{
		MemTotalBytes:   1000 << 20,
		MemAvailBytes:   600 << 20,
		DiskPct:         40,
		ETAOMMMin:       10,
		DiskETAFullDays: 0.5,
	}
	if got := ComputeSurvivalStatus(healthyWithETA); got != core.SurvivalOK {
		t.Fatalf("expected SurvivalOK when memAvailPct=60%% and diskPct=40%%, got %s", got)
	}

	// 3. Ext4 0 user-available bytes (5% root reserved blocks remaining) must report 100% disk and Critical.
	procDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal: 1024000 kB\nMemAvailable: 900000 kB\n"), 0o644)
	sc := NewSurvivalCollector("node-ext4", 10*time.Second, nil)
	sc.SetProcRoot(procDir)
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 5 << 30, AvailBytes: 0, InodesTotal: 1000, InodesFree: 900}, nil
	})
	if _, err := sc.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sc.Latest().DiskPct != 100 || sc.Latest().Status != core.SurvivalCritical {
		t.Fatalf("expected DiskPct=100 Critical on ext4 0-avail, got pct=%.2f status=%s", sc.Latest().DiskPct, sc.Latest().Status)
	}
}

func TestSurvivalCollectorFirstSampleRealProcStatNonZeroWhenBusy(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("/proc/stat not available")
	}

	sc := NewSurvivalCollector("real-host", 10*time.Second, nil)
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 1000, InodesFree: 900}, nil
	})

	// Keep one CPU busy during the initial ~120ms delta window so /proc/stat records non-zero active ticks.
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		var x uint64
		for !stop.Load() {
			x += 7
			if x%100000 == 0 {
				_ = strings.Repeat("a", 1)
			}
		}
	}()
	defer func() {
		stop.Store(true)
		<-done
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := sc.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	stop.Store(true)
	<-done

	m := sc.Latest()
	if m.CPUPct <= 0 || m.CPUPct > 100 {
		t.Fatalf("expected non-zero first-sample CPU%% on real /proc/stat under load, got %.2f%%", m.CPUPct)
	}
}

func TestServicesDockerCrashLoopAndHostMountSeparation(t *testing.T) {
	sc := NewServicesCollector("node-dock", time.Minute)
	sc.listSystemdFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return nil, nil }

	var containers []core.ServiceStatus
	sc.listDockerFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return containers, nil }

	// Poll 1: restarting + dead + active host_mount + stopped privileged + healthy running.
	containers = []core.ServiceStatus{
		{Name: "crasher", Kind: core.ServiceKindDocker, State: "restarting", SubState: "Restarting (1) 2s ago", Active: false, Healthy: false},
		{Name: "deadbox", Kind: core.ServiceKindDocker, State: "dead", SubState: "Dead", Active: false, Healthy: false},
		{Name: "rootmount", Kind: core.ServiceKindDocker, State: "running", SubState: "Up 2h [host_mount=/root]", Active: true, Healthy: true},
		{Name: "stoppedpriv", Kind: core.ServiceKindDocker, State: "exited", SubState: "Exited (0) 3h ago", Active: false, Healthy: false, Privileged: true},
		{Name: "worker", Kind: core.ServiceKindDocker, State: "running", SubState: "Up 1h", Active: true, Healthy: true},
	}
	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byFP := make(map[string]core.Signal, len(sigs))
	for _, s := range sigs {
		byFP[s.Fingerprint] = s
	}
	if _, ok := byFP["service_down:node-dock:docker:crasher"]; !ok {
		t.Fatalf("expected service_down for restarting container, got %+v", sigs)
	}
	if _, ok := byFP["service_down:node-dock:docker:deadbox"]; !ok {
		t.Fatalf("expected service_down for dead container, got %+v", sigs)
	}
	if risk, ok := byFP["docker_risk:node-dock:rootmount"]; !ok || strings.Contains(risk.Title, "docker.sock") || !strings.Contains(risk.Title, "host root") {
		t.Fatalf("expected host root docker_risk (not docker.sock), got %+v", risk)
	}
	if _, ok := byFP["docker_risk:node-dock:stoppedpriv"]; ok {
		t.Fatalf("expected stopped privileged container not to emit docker_risk")
	}

	// Poll 2: worker crashes (running -> exited non-zero) must trigger service_down.
	containers = []core.ServiceStatus{
		{Name: "worker", Kind: core.ServiceKindDocker, State: "exited", SubState: "Exited (137) 1s ago", Active: false, Healthy: false},
	}
	sigs2, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs2) != 1 || sigs2[0].Fingerprint != "service_down:node-dock:docker:worker" {
		t.Fatalf("expected service_down on running->exited(137) transition, got %+v", sigs2)
	}
}

func TestDDOSLogsSSHSpoofOverlongLineAndEOFSeek(t *testing.T) {
	dc := NewDDOSLogsCollector("node-ssh", time.Minute, nil, nil, nil)
	now := time.Now().UTC()

	// 1. Attacker username containing "from 1.2.3.4" must blame real source IP 203.0.113.9, not 1.2.3.4.
	var lines []string
	for i := 0; i < 12; i++ {
		lines = append(lines, `Dec 20 12:00:00 host sshd[123]: Invalid user from 1.2.3.4 from 203.0.113.9 port 54321`)
	}
	for i := 0; i < 12; i++ {
		lines = append(lines, `Dec 20 12:00:00 host sshd[124]: pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=198.51.100.8`)
	}
	sigs, _ := dc.AnalyzeSSHLogLines(lines, now)
	gotIPs := make(map[string]bool)
	for _, s := range sigs {
		if ip, ok := s.RawData["ip"].(string); ok {
			gotIPs[ip] = true
		}
	}
	if gotIPs["1.2.3.4"] || !gotIPs["203.0.113.9"] || !gotIPs["198.51.100.8"] {
		t.Fatalf("unexpected SSH brute IPs: %+v (sigs=%+v)", gotIPs, sigs)
	}

	// 2. readNewLines seeks to EOF on first call and survives >256KB overlong lines on subsequent calls.
	logPath := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(logPath, []byte("historical-line-1\nhistorical-line-2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if first := dc.readNewLines(logPath, 512*1024); len(first) != 0 {
		t.Fatalf("expected 0 lines on first poll (EOF seek), got %d", len(first))
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(strings.Repeat("X", 300*1024) + "\n")
	_, _ = f.WriteString("fresh-after-huge-line\n")
	_ = f.Close()

	second := dc.readNewLines(logPath, 512*1024)
	if len(second) != 1 || second[0] != "fresh-after-huge-line" {
		t.Fatalf("expected overlong line skipped and subsequent line preserved, got %v", second)
	}
}

func TestManagerForceImmediateCooldown(t *testing.T) {
	mgr := NewManager(nil, nil, 10*time.Minute)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return now }

	// Urgent security/MAYDAY ForceImmediate signals keep the bounded 2m cooldown.
	urgent := core.Signal{
		Source:         "intrusion",
		NodeID:         "n1",
		Fingerprint:    "mayday:n1:/etc/vigil/vigil.env:42",
		Title:          "MAYDAY: /etc/vigil/vigil.env accessed",
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
	}
	if !mgr.Accept(context.Background(), urgent) {
		t.Fatalf("expected initial urgent ForceImmediate signal accepted")
	}
	now = now.Add(30 * time.Second)
	if mgr.Accept(context.Background(), urgent) {
		t.Fatalf("expected repeated urgent ForceImmediate signal suppressed during 2m cooldown")
	}
	now = now.Add(2 * time.Minute)
	if !mgr.Accept(context.Background(), urgent) {
		t.Fatalf("expected urgent ForceImmediate signal accepted after 2m cooldown (even within 10m dedupWindow)")
	}

	// Unchanged persistent survival disk signals are rate-limited to the 6h heartbeat,
	// while concurrent critical OOM uses its own urgent survival:n1:oom fingerprint (2m cooldown).
	surv := core.Signal{
		Source:         "survival",
		NodeID:         "n1",
		Fingerprint:    "survival:n1:disk:/",
		Title:          "disk 98%",
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
		RawData:        map[string]any{"status": core.SurvivalCritical},
	}
	if !mgr.Accept(context.Background(), surv) {
		t.Fatalf("expected initial survival critical signal accepted")
	}
	oomSig := core.Signal{
		Source:         "survival",
		NodeID:         "n1",
		Fingerprint:    "survival:n1:oom",
		Title:          "OOM killer triggered",
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
		RawData:        map[string]any{"status": core.SurvivalCritical, "oom_kills_recent": 1},
	}
	if !mgr.Accept(context.Background(), oomSig) {
		t.Fatalf("expected concurrent survival:n1:oom accepted while survival:n1:disk:/ is open")
	}
	now = now.Add(30 * time.Minute)
	if mgr.Accept(context.Background(), surv) {
		t.Fatalf("expected unchanged persistent survival disk signal suppressed within 6h heartbeat")
	}
	if !mgr.Accept(context.Background(), oomSig) {
		t.Fatalf("expected urgent survival:n1:oom accepted after 2m cooldown")
	}
	// Clearing fingerprint on resolution allows immediate recurrence within 6h.
	mgr.ClearFingerprint(surv.Fingerprint)
	if !mgr.Accept(context.Background(), surv) {
		t.Fatalf("expected survival disk signal accepted immediately after ClearFingerprint")
	}
	now = now.Add(6 * time.Hour)
	if !mgr.Accept(context.Background(), surv) {
		t.Fatalf("expected unchanged persistent survival signal accepted after 6h heartbeat")
	}
}
