package collector

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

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
