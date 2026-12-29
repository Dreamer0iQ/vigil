package web

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func openSSEWithCookie(t *testing.T, ctx context.Context, baseURL string, c *http.Cookie) (*http.Response, *bufio.Scanner) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "event: ready") {
			return resp, sc
		}
	}
	resp.Body.Close()
	t.Fatalf("SSE stream ended before event: ready (err=%v)", sc.Err())
	return nil, nil
}

type deadlineTestResponseWriter struct {
	mu            sync.Mutex
	header        http.Header
	status        int
	buf           bytes.Buffer
	writeDeadline time.Time
	nonZeroSets   int
	zeroClears    int
	stallFlush    bool
	flushErr      error
	flushes       int
}

func newDeadlineTestResponseWriter(stall bool) *deadlineTestResponseWriter {
	return &deadlineTestResponseWriter{
		header:     make(http.Header),
		stallFlush: stall,
	}
}

func (w *deadlineTestResponseWriter) Header() http.Header { return w.header }

func (w *deadlineTestResponseWriter) WriteHeader(code int) {
	w.mu.Lock()
	w.status = code
	w.mu.Unlock()
}

func (w *deadlineTestResponseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *deadlineTestResponseWriter) Flush() {
	_ = w.FlushError()
}

func (w *deadlineTestResponseWriter) FlushError() error {
	w.mu.Lock()
	w.flushes++
	stall := w.stallFlush
	dl := w.writeDeadline
	forcedErr := w.flushErr
	w.mu.Unlock()

	if forcedErr != nil {
		return forcedErr
	}
	if stall {
		if !dl.IsZero() {
			if wait := time.Until(dl); wait > 0 {
				time.Sleep(wait)
			}
			return os.ErrDeadlineExceeded
		}
		// Should never happen when per-event write deadline is set!
		time.Sleep(5 * time.Second)
		return errors.New("stalled without write deadline")
	}
	return nil
}

func (w *deadlineTestResponseWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.writeDeadline = t
	if t.IsZero() {
		w.zeroClears++
	} else {
		w.nonZeroSets++
	}
	w.mu.Unlock()
	return nil
}

func TestSSEConnectionCapReturns429AndReclaimsSlots(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r7-sse-tok"
	b := bus.New()
	srv := New(Deps{
		Config:   cfg,
		EventBus: b,
	})
	srv.maxSSEClients = 2
	srv.keepaliveEvery = 5 * time.Second
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	openSSE := func() (context.CancelFunc, *http.Response) {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
		if err != nil {
			t.Fatalf("new SSE req: %v", err)
		}
		req.Header.Set("Authorization", "Bearer r7-sse-tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("do SSE req: %v", err)
		}
		if resp.StatusCode == http.StatusOK {
			// Wait for initial "event: ready" line so handler has definitely registered the slot.
			br := bufio.NewReader(resp.Body)
			line, rErr := br.ReadString('\n')
			if rErr != nil || !strings.Contains(line, "event: ready") {
				resp.Body.Close()
				cancel()
				t.Fatalf("expected event: ready, got %q (err=%v)", line, rErr)
			}
		}
		return cancel, resp
	}

	cancel1, resp1 := openSSE()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 1 status = %d, want 200", resp1.StatusCode)
	}
	cancel2, resp2 := openSSE()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 2 status = %d, want 200", resp2.StatusCode)
	}

	// Third concurrent SSE client must be rejected with HTTP 429 + Retry-After.
	resp3 := doReq(t, http.MethodGet, ts.URL+"/api/stream", "r7-sse-tok", nil)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("SSE client 3 status = %d, want 429", resp3.StatusCode)
	}
	if resp3.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 SSE response")
	}

	// Disconnect client 1 and verify slot is reclaimed.
	cancel1()
	resp1.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for srv.sseClients.Load() >= 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := srv.sseClients.Load(); got != 1 {
		t.Fatalf("expected sseClients to drop to 1 after disconnect, got %d", got)
	}

	cancel4, resp4 := openSSE()
	if resp4.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 4 after slot release status = %d, want 200", resp4.StatusCode)
	}

	cancel2()
	resp2.Body.Close()
	cancel4()
	resp4.Body.Close()
}

func TestLogoutImmediatelyCancelsActiveSSEStream(t *testing.T) {
	env := newTestEnv(t, "sse-logout-tok")
	// Keep keepalive long so only immediate cancellation can terminate the stream promptly.
	env.srv.keepaliveEvery = 30 * time.Second

	c1 := loginForCookie(t, env.ts.URL, "sse-logout-tok")
	c2 := loginForCookie(t, env.ts.URL, "sse-logout-tok")

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	resp1, sc1 := openSSEWithCookie(t, ctx1, env.ts.URL, c1)
	defer resp1.Body.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	resp2, sc2 := openSSEWithCookie(t, ctx2, env.ts.URL, c2)
	defer resp2.Body.Close()

	if got := env.srv.sseClients.Load(); got != 2 {
		t.Fatalf("active SSE clients = %d, want 2", got)
	}

	done1 := make(chan struct{})
	go func() {
		for sc1.Scan() {
		}
		close(done1)
	}()

	done2 := make(chan struct{})
	go func() {
		for sc2.Scan() {
		}
		close(done2)
	}()

	serverURL, _ := url.Parse(env.ts.URL)
	logoutReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/logout", nil)
	logoutReq.AddCookie(c1)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutReq.Header.Set("Origin", serverURL.Scheme+"://"+serverURL.Host)
	logoutResp, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/logout status = %d, want 200", logoutResp.StatusCode)
	}

	// Session 1's SSE stream MUST disconnect immediately on logout.
	select {
	case <-done1:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("SSE stream for logged-out session did not terminate promptly")
	}

	// Session 2's SSE stream MUST still be alive!
	select {
	case <-done2:
		t.Fatalf("unrelated session c2 SSE stream terminated when c1 logged out")
	case <-time.After(100 * time.Millisecond):
	}

	// Reconnecting SSE with logged-out cookie MUST return 401.
	reReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/stream", nil)
	reReq.AddCookie(c1)
	reResp, err := http.DefaultClient.Do(reReq)
	if err != nil {
		t.Fatal(err)
	}
	reResp.Body.Close()
	if reResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked cookie /api/stream reconnect status = %d, want 401", reResp.StatusCode)
	}

	cancel2()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatalf("session c2 SSE stream did not close after client cancel")
	}
}

func TestAuthTokenRotationInvalidatesSessionsAndCancelsSSE(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "rot-token-v1"
	var cfgMu sync.RWMutex
	eb := bus.New()
	st := store.NewMemoryStore()
	defer st.Close()

	srv := New(Deps{
		Config:   cfg,
		ConfigMu: &cfgMu,
		Store:    st,
		EventBus: eb,
	})
	defer srv.Close()
	srv.keepaliveEvery = 30 * time.Second
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cV1 := loginForCookie(t, ts.URL, "rot-token-v1")

	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	sseResp, sc := openSSEWithCookie(t, sseCtx, ts.URL, cV1)
	defer sseResp.Body.Close()

	sseDone := make(chan struct{})
	go func() {
		for sc.Scan() {
		}
		close(sseDone)
	}()

	// Rotate cfg.Web.AuthToken from v1 -> v2.
	cfgMu.Lock()
	cfg.Web.AuthToken = "rot-token-v2"
	cfgMu.Unlock()

	// Previously issued cookie MUST now be rejected with 401, and sweeping MUST cancel its SSE stream immediately!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	req.AddCookie(cV1)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie issued before token rotation status = %d, want 401", resp.StatusCode)
	}

	select {
	case <-sseDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("SSE stream from pre-rotation session did not terminate on token rotation")
	}

	// Rotating back to v1 MUST NOT resurrect deleted v1 sessions.
	cfgMu.Lock()
	cfg.Web.AuthToken = "rot-token-v1"
	cfgMu.Unlock()

	reqAgain, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	reqAgain.AddCookie(cV1)
	respAgain, err := http.DefaultClient.Do(reqAgain)
	if err != nil {
		t.Fatal(err)
	}
	respAgain.Body.Close()
	if respAgain.StatusCode != http.StatusUnauthorized {
		t.Fatalf("swept v1 cookie resurrected after rotating back to v1: status = %d, want 401", respAgain.StatusCode)
	}

	// Also verify event/keepalive path terminates SSE even if no other HTTP request triggers currentAuthToken().
	srv.keepaliveEvery = 25 * time.Millisecond
	cV1Fresh := loginForCookie(t, ts.URL, "rot-token-v1")
	sseCtx2, sseCancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel2()
	sseResp2, sc2 := openSSEWithCookie(t, sseCtx2, ts.URL, cV1Fresh)
	defer sseResp2.Body.Close()

	var receivedAfterRotation atomic.Bool
	sseDone2 := make(chan struct{})
	go func() {
		for sc2.Scan() {
			if strings.Contains(sc2.Text(), "post_rotation_secret_event") {
				receivedAfterRotation.Store(true)
			}
		}
		close(sseDone2)
	}()

	cfgMu.Lock()
	cfg.Web.AuthToken = "rot-token-v3"
	cfgMu.Unlock()
	eb.Publish(core.BusEvent{Type: "audit", Payload: map[string]any{"msg": "post_rotation_secret_event"}})

	select {
	case <-sseDone2:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("SSE stream did not terminate after silent token rotation")
	}
	if receivedAfterRotation.Load() {
		t.Fatalf("SSE stream leaked event published after token rotation")
	}
}

func TestSSEPerIPConcurrentCapAndCleanup(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "sse-ip-cap-tok"
	cfg.Web.TrustedProxies = []string{"127.0.0.1"}

	srv := New(Deps{
		Config:   cfg,
		EventBus: bus.New(),
	})
	srv.keepaliveEvery = 10 * time.Second
	defer srv.Close()
	if srv.maxSSEClientsPerIP != 8 {
		t.Fatalf("default maxSSEClientsPerIP = %d, want 8", srv.maxSSEClientsPerIP)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	openSSEFromIP := func(ip string) (context.CancelFunc, *http.Response) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer sse-ip-cap-tok")
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /api/stream (ip=%s): %v", ip, err)
		}
		if resp.StatusCode == http.StatusOK {
			br := bufio.NewReader(resp.Body)
			line, rErr := br.ReadString('\n')
			if rErr != nil || !strings.Contains(line, "event: ready") {
				resp.Body.Close()
				cancel()
				t.Fatalf("SSE (ip=%s) expected event: ready, got %q (err=%v)", ip, line, rErr)
			}
		}
		return cancel, resp
	}

	type sseHandle struct {
		cancel context.CancelFunc
		resp   *http.Response
	}
	closeHandle := func(h sseHandle) {
		h.cancel()
		h.resp.Body.Close()
	}

	// 1. Open 8 concurrent streams from IP A -> all succeed.
	ipA := make([]sseHandle, 0, defaultMaxSSEClientsPerIP)
	for i := 0; i < defaultMaxSSEClientsPerIP; i++ {
		c, r := openSSEFromIP("203.0.113.10")
		if r.StatusCode != http.StatusOK {
			t.Fatalf("IP A stream #%d status = %d, want 200", i+1, r.StatusCode)
		}
		ipA = append(ipA, sseHandle{cancel: c, resp: r})
	}

	// 2. 9th concurrent stream from IP A MUST be rejected with 429 Too Many Requests + Retry-After.
	c9, r9 := openSSEFromIP("203.0.113.10")
	r9.Body.Close()
	c9()
	if r9.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("IP A 9th concurrent SSE stream status = %d, want 429", r9.StatusCode)
	}
	if r9.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on per-IP 429 SSE response")
	}

	// 3. Independent IP B MUST still be allowed while IP A is saturated.
	cB, rB := openSSEFromIP("203.0.113.20")
	if rB.StatusCode != http.StatusOK {
		t.Fatalf("IP B stream while IP A capped status = %d, want 200", rB.StatusCode)
	}

	// 4. Disconnecting 1 stream from IP A cleanly frees its per-IP slot.
	closeHandle(ipA[0])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.sseIPMu.Lock()
		n := srv.sseClientsByIP["203.0.113.10"]
		srv.sseIPMu.Unlock()
		if n == defaultMaxSSEClientsPerIP-1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cAExtra, rAExtra := openSSEFromIP("203.0.113.10")
	if rAExtra.StatusCode != http.StatusOK {
		t.Fatalf("IP A stream after disconnect status = %d, want 200", rAExtra.StatusCode)
	}

	// Clean up IP A and IP B.
	for i := 1; i < len(ipA); i++ {
		closeHandle(ipA[i])
	}
	closeHandle(sseHandle{cancel: cAExtra, resp: rAExtra})
	closeHandle(sseHandle{cancel: cB, resp: rB})

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.sseIPMu.Lock()
		nMap := len(srv.sseClientsByIP)
		srv.sseIPMu.Unlock()
		if srv.sseClients.Load() == 0 && nMap == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.sseIPMu.Lock()
	remainingMap := len(srv.sseClientsByIP)
	srv.sseIPMu.Unlock()
	if srv.sseClients.Load() != 0 || remainingMap != 0 {
		t.Fatalf("SSE counters did not drain cleanly: global=%d mapEntries=%d", srv.sseClients.Load(), remainingMap)
	}

	// 5. IPv6 /64 bucketing prevents interface-ID rotation from bypassing the per-IP cap.
	v6Handles := make([]sseHandle, 0, defaultMaxSSEClientsPerIP)
	for i := 1; i <= defaultMaxSSEClientsPerIP; i++ {
		c, r := openSSEFromIP(fmt.Sprintf("2001:db8:cafe:1111::%d", i))
		if r.StatusCode != http.StatusOK {
			t.Fatalf("IPv6 /64 stream #%d status = %d, want 200", i, r.StatusCode)
		}
		v6Handles = append(v6Handles, sseHandle{cancel: c, resp: r})
	}
	cV6Over, rV6Over := openSSEFromIP("2001:db8:cafe:1111::99")
	rV6Over.Body.Close()
	cV6Over()
	if rV6Over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("IPv6 same-/64 9th stream status = %d, want 429", rV6Over.StatusCode)
	}
	cV6Other, rV6Other := openSSEFromIP("2001:db8:cafe:2222::1")
	if rV6Other.StatusCode != http.StatusOK {
		t.Fatalf("IPv6 different-/64 stream status = %d, want 200", rV6Other.StatusCode)
	}
	closeHandle(sseHandle{cancel: cV6Other, resp: rV6Other})
	for _, h := range v6Handles {
		closeHandle(h)
	}
}

func TestSSESetsPerEventWriteDeadlineAndExitsOnStalledClient(t *testing.T) {
	t.Run("http_server_sets_read_timeout_without_global_write_timeout", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "srv-timeout-tok"
		srv := New(Deps{Config: cfg})
		defer srv.Close()

		httpSrv := srv.newHTTPServer("127.0.0.1:0")
		if httpSrv.ReadHeaderTimeout != 10*time.Second {
			t.Fatalf("ReadHeaderTimeout = %v, want 10s", httpSrv.ReadHeaderTimeout)
		}
		if httpSrv.ReadTimeout != 30*time.Second {
			t.Fatalf("ReadTimeout = %v, want 30s", httpSrv.ReadTimeout)
		}
		if httpSrv.WriteTimeout != 0 {
			t.Fatalf("WriteTimeout = %v, want 0 (per-request/per-event deadlines)", httpSrv.WriteTimeout)
		}
	})

	t.Run("stalled_client_times_out_and_releases_slot", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "sse-dl-tok"
		srv := New(Deps{Config: cfg, EventBus: bus.New()})
		defer srv.Close()
		srv.sseWriteTimeout = 35 * time.Millisecond
		srv.keepaliveEvery = 20 * time.Millisecond

		rw := newDeadlineTestResponseWriter(true)
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/stream", nil)
		req.RemoteAddr = "198.51.100.44:12345"
		req.Header.Set("Authorization", "Bearer sse-dl-tok")

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.Handler().ServeHTTP(rw, req)
		}()

		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("stalled SSE client did not exit after per-event write deadline expired")
		}

		rw.mu.Lock()
		nonZero := rw.nonZeroSets
		rw.mu.Unlock()
		if nonZero < 1 {
			t.Fatalf("expected SetWriteDeadline to be set before SSE write, got %d calls", nonZero)
		}
		if got := srv.sseClients.Load(); got != 0 {
			t.Fatalf("stalled SSE client leaked slot: sseClients=%d, want 0", got)
		}
	})

	t.Run("healthy_stream_stays_alive_across_multiple_deadlines", func(t *testing.T) {
		evBus := bus.New()
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "sse-ok-tok"
		srv := New(Deps{Config: cfg, EventBus: evBus})
		defer srv.Close()
		// Keepalive longer than sseWriteTimeout to prove idle wait clears the deadline cleanly.
		srv.sseWriteTimeout = 25 * time.Millisecond
		srv.keepaliveEvery = 45 * time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		rw := newDeadlineTestResponseWriter(false)
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/stream", nil).WithContext(ctx)
		req.RemoteAddr = "198.51.100.45:12345"
		req.Header.Set("Authorization", "Bearer sse-ok-tok")

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.Handler().ServeHTTP(rw, req)
		}()

		// Wait longer than sseWriteTimeout so idle gap + keepalive + live bus event all occur.
		time.Sleep(65 * time.Millisecond)
		evBus.Publish(core.BusEvent{Type: "incident_updated", NodeID: "edge-1", TS: time.Now().UTC()})
		time.Sleep(35 * time.Millisecond)
		cancel()

		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("healthy SSE stream did not exit on context cancel")
		}

		rw.mu.Lock()
		body := rw.buf.String()
		nonZero := rw.nonZeroSets
		zeroClears := rw.zeroClears
		rw.mu.Unlock()

		if !strings.Contains(body, "event: ready") || !strings.Contains(body, ": keepalive") || !strings.Contains(body, "event: incident_updated") {
			t.Fatalf("healthy SSE stream missed expected frames: %q", body)
		}
		if nonZero < 3 {
			t.Fatalf("expected per-event SetWriteDeadline before ready+keepalive+event, got %d", nonZero)
		}
		if zeroClears < 3 {
			t.Fatalf("expected deadline cleared between idle events, got %d", zeroClears)
		}
	})
}
