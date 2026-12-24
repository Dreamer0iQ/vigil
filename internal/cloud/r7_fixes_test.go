package cloud

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"vigil/internal/netguard"
)

func TestNewSafeHTTPTransportClearsProxy(t *testing.T) {
	if tr := newSafeHTTPTransport(nil); tr.Proxy != nil {
		t.Fatal("expected newSafeHTTPTransport(nil).Proxy to be nil")
	}
	baseWithProxy := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if tr := newSafeHTTPTransport(baseWithProxy); tr.Proxy != nil {
		t.Fatal("expected newSafeHTTPTransport(baseWithProxy).Proxy to be nil")
	}

	// Verify HTTP_PROXY / HTTPS_PROXY cannot bypass safeEgressDialContext IMDS/SSRF guard.
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied-imds-secret"))
	}))
	defer proxySrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	client := ensureSafeHTTPClient(nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected IMDS request to be blocked even with HTTP_PROXY set")
	}
	if !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("expected netguard.ErrBlockedIP error, got: %v", err)
	}
	if hits := proxyHits.Load(); hits != 0 {
		t.Fatalf("HTTP_PROXY bypassed safeEgressDialContext: proxy received %d hits", hits)
	}
}
