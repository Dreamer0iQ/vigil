package collector

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeHTTPExposureDetectsHTTPSServer(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DATABASE_URL=postgres://user:pass@localhost/app\n"))
		case "/admin":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><title>Admin Dashboard</title><body>Welcome to the Admin Panel</body></html>"))
		case "/":
			if orig := r.Header.Get("Origin"); orig != "" {
				w.Header().Set("Access-Control-Allow-Origin", orig)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><head><title>Index of /</title></head><body><a href=\"backup.tar.gz\">backup.tar.gz</a></body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatalf("split host/port from %s: %v", ts.URL, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}

	findings := ProbeHTTPExposure(context.Background(), host, port)
	joined := strings.Join(findings, " | ")
	for _, want := range []string{
		"exposed /.env (HTTPS 200)",
		"exposed unauthenticated /admin (HTTPS 200)",
		"exposed directory listing on / (HTTPS 200)",
		"reflected CORS Origin with Allow-Credentials: true",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected HTTPS exposure finding %q, got %v", want, findings)
		}
	}

	// Verify a login-gated /admin over HTTPS does NOT false-positive.
	gated := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><title>Admin Panel Login</title><form><input type="password" name="pw"></form></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gated.Close()

	gHost, gPortStr, _ := net.SplitHostPort(strings.TrimPrefix(gated.URL, "https://"))
	gPort, _ := strconv.Atoi(gPortStr)
	gatedFindings := ProbeHTTPExposure(context.Background(), gHost, gPort)
	if len(gatedFindings) != 0 {
		t.Fatalf("expected 0 findings for password-gated /admin over HTTPS, got %v", gatedFindings)
	}

	// Verify known TLS port helper covers 443, 8443, 4443, 9443.
	for _, p := range []int{443, 8443, 4443, 9443} {
		if !isKnownTLSPort(p) {
			t.Errorf("expected port %d to be classified as known TLS port", p)
		}
	}
	if isKnownTLSPort(80) || isKnownTLSPort(8080) {
		t.Errorf("did not expect port 80/8080 to be classified as known TLS port")
	}
}

func TestProbeDockerUnauthDetectsHTTPSAndTLS2376(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Port 2376 (Docker TLS default) must probe HTTPS first with HTTP fallback;
	//    port 2375 probes HTTP first with HTTPS fallback.
	if got := dockerProbeSchemes(2376); !slices.Equal(got, []string{"https", "http"}) {
		t.Fatalf("dockerProbeSchemes(2376) = %v, want [https http]", got)
	}
	if got := dockerProbeSchemes(2375); !slices.Equal(got, []string{"http", "https"}) {
		t.Fatalf("dockerProbeSchemes(2375) = %v, want [http https]", got)
	}

	// 2. Unauthenticated TLS Docker daemon (no client cert required) MUST be detected via HTTPS.
	tlsDocker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.47","Os":"linux"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer tlsDocker.Close()

	tlsHost, tlsPortStr, err := net.SplitHostPort(strings.TrimPrefix(tlsDocker.URL, "https://"))
	if err != nil {
		t.Fatalf("split host/port from %s: %v", tlsDocker.URL, err)
	}
	tlsPort, err := strconv.Atoi(tlsPortStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", tlsPortStr, err)
	}

	if !probeDockerUnauth(ctx, tlsHost, tlsPort) {
		t.Fatalf("expected probeDockerUnauth to detect unauthenticated TLS Docker daemon on %s:%d", tlsHost, tlsPort)
	}

	// Also exercise direct HTTPS scheme probe directly (as used first on port 2376).
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test against httptest.NewTLSServer
	}
	defer tr.CloseIdleConnections()
	httpsClient := &http.Client{Timeout: 500 * time.Millisecond, Transport: tr}
	if ok, status, err := probeDockerUnauthWithScheme(ctx, httpsClient, "https", tlsHost, tlsPort); err != nil || !ok || status != http.StatusOK {
		t.Fatalf("direct HTTPS probe failed: ok=%v status=%d err=%v", ok, status, err)
	}

	// 3. Plain HTTP Docker daemon MUST still be detected (including HTTP fallback path).
	httpDocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.47"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer httpDocker.Close()

	hHost, hPortStr, _ := net.SplitHostPort(strings.TrimPrefix(httpDocker.URL, "http://"))
	hPort, _ := strconv.Atoi(hPortStr)
	if !probeDockerUnauth(ctx, hHost, hPort) {
		t.Fatalf("expected probeDockerUnauth to detect plain HTTP Docker daemon on %s:%d", hHost, hPort)
	}

	// 4. Properly secured mTLS Docker daemon (RequireAndVerifyClientCert) MUST return false.
	mtlsDocker := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.47"}`))
	}))
	mtlsDocker.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	mtlsDocker.StartTLS()
	defer mtlsDocker.Close()

	mHost, mPortStr, _ := net.SplitHostPort(strings.TrimPrefix(mtlsDocker.URL, "https://"))
	mPort, _ := strconv.Atoi(mPortStr)
	if probeDockerUnauth(ctx, mHost, mPort) {
		t.Fatalf("expected mTLS-protected Docker daemon on %s:%d NOT to be flagged as unauthenticated", mHost, mPort)
	}
}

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

// TestV050LowExposureIptablesWaitFlag verifies GetFirewallStatus passes "-w 5" to iptables.
func TestV050LowExposureIptablesWaitFlag(t *testing.T) {
	binDir := t.TempDir()
	argsFile := filepath.Join(binDir, "iptables.args")
	fakeIptables := filepath.Join(binDir, "iptables")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\necho '-P INPUT ACCEPT'\n"
	if err := os.WriteFile(fakeIptables, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// Restrict PATH to binDir only so ufw/nft are absent and iptables fallback is invoked.
	t.Setenv("PATH", binDir)

	out := GetFirewallStatus(context.Background())
	if !strings.Contains(out, "=== iptables ===") || !strings.Contains(out, "-P INPUT ACCEPT") {
		t.Fatalf("unexpected GetFirewallStatus output: %q", out)
	}
	gotArgsBytes, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read recorded iptables args: %v", err)
	}
	gotArgs := strings.Split(strings.TrimSpace(string(gotArgsBytes)), "\n")
	wantArgs := []string{"-w", "5", "-S"}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("iptables args = %q, want %q", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("iptables arg[%d] = %q, want %q (all=%q)", i, gotArgs[i], wantArgs[i], gotArgs)
		}
	}
}

// TestExposureProbesIgnoreHTTPProxyEnv verifies that ProbeHTTPExposure and
// probeDockerUnauth explicitly set Proxy: nil so HTTP_PROXY/HTTPS_PROXY
// environment variables cannot hijack local exposure probes.
func TestExposureProbesIgnoreHTTPProxyEnv(t *testing.T) {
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

	// Target 1: local HTTP exposure server returning /.env.
	targetHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("SECRET_TOKEN=test123\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer targetHTTP.Close()

	hHost, hPortStr, _ := net.SplitHostPort(strings.TrimPrefix(targetHTTP.URL, "http://"))
	hPort, _ := strconv.Atoi(hPortStr)
	findings := ProbeHTTPExposure(context.Background(), hHost, hPort)
	if len(findings) == 0 {
		t.Fatal("expected ProbeHTTPExposure to reach local server directly despite HTTP_PROXY")
	}

	// Target 2: local unauthenticated Docker daemon.
	targetDocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.47"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer targetDocker.Close()

	dHost, dPortStr, _ := net.SplitHostPort(strings.TrimPrefix(targetDocker.URL, "http://"))
	dPort, _ := strconv.Atoi(dPortStr)
	if !probeDockerUnauth(context.Background(), dHost, dPort) {
		t.Fatal("expected probeDockerUnauth to reach local server directly despite HTTP_PROXY")
	}

	if proxyHits.Load() != 0 {
		t.Fatalf("SECURITY REGRESSION: exposure probes routed %d request(s) through HTTP_PROXY", proxyHits.Load())
	}
}
