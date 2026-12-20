package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

func TestNoopController(t *testing.T) {
	c := New(config.CloudConfig{})
	if c.ProviderName() != "none" {
		t.Fatalf("ProviderName() = %q, want none", c.ProviderName())
	}
	node := core.NodeInfo{ID: "n1", Name: "node-1"}
	ctx := context.Background()
	if !errors.Is(c.FirewallLock(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from FirewallLock")
	}
	if _, err := c.Snapshot(ctx, node); !errors.Is(err, ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from Snapshot")
	}
	if !errors.Is(c.PowerOff(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from PowerOff")
	}
	if !errors.Is(c.Suspend(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from Suspend")
	}
}

func TestHetznerController(t *testing.T) {
	type captured struct {
		method string
		path   string
		auth   string
		body   string
	}
	var mu sync.Mutex
	var reqs []captured

	const secret = "hetzner-super-secret-token"
	var fwApplyTo string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, captured{
			method: r.Method,
			path:   r.URL.Path,
			auth:   r.Header.Get("Authorization"),
			body:   string(b),
		})
		applyToResp := fwApplyTo
		mu.Unlock()

		if r.Method == http.MethodGet && r.URL.Path == "/firewalls/42" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"firewall":{"id":42,"apply_to":` + applyToResp + `}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/actions/create_image") {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"image":{"id":987654},"action":{"id":123}}`))
			return
		}
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("bad token: " + secret))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":{"id":1}}`))
	}))
	defer srv.Close()

	ctrl := New(config.CloudConfig{
		Provider:   "hetzner",
		APIToken:   secret,
		Endpoint:   srv.URL,
		FirewallID: "42",
	})
	if ctrl.ProviderName() != "hetzner" {
		t.Fatalf("ProviderName = %q", ctrl.ProviderName())
	}

	ctx := context.Background()
	node := core.NodeInfo{ID: "srv-1", Name: "web-1", CloudInstanceID: "12345"}

	// Case 1: FirewallID scoped strictly to server 12345 -> set_rules on firewall 42.
	mu.Lock()
	fwApplyTo = `[{"type":"server","server":{"id":12345}}]`
	mu.Unlock()
	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatalf("FirewallLock(scoped): %v", err)
	}
	// Case 2: Shared FirewallID covering multiple servers -> creates per-server firewall instead of wiping 42.
	mu.Lock()
	fwApplyTo = `[{"type":"server","server":{"id":12345}},{"type":"server","server":{"id":67890}}]`
	mu.Unlock()
	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatalf("FirewallLock(shared): %v", err)
	}
	snapID, err := ctrl.Snapshot(ctx, node)
	if err != nil || snapID != "987654" {
		t.Fatalf("Snapshot = (%q, %v), want (987654, nil)", snapID, err)
	}
	if err := ctrl.PowerOff(ctx, node); err != nil {
		t.Fatalf("PowerOff: %v", err)
	}
	if err := ctrl.Suspend(ctx, node); err != nil {
		t.Fatalf("Suspend: %v", err)
	}

	// Verify create-firewall fallback when FirewallID is empty.
	ctrlNoFW := New(config.CloudConfig{
		Provider: "hetzner",
		APIToken: secret,
		Endpoint: srv.URL,
	})
	if err := ctrlNoFW.FirewallLock(ctx, node); err != nil {
		t.Fatalf("FirewallLock(create): %v", err)
	}

	mu.Lock()
	wantPaths := []string{
		"/firewalls/42",
		"/firewalls/42/actions/set_rules",
		"/firewalls/42",
		"/firewalls",
		"/servers/12345/actions/create_image",
		"/servers/12345/actions/poweroff",
		"/servers/12345/actions/shutdown",
		"/firewalls",
	}
	if len(reqs) != len(wantPaths) {
		mu.Unlock()
		t.Fatalf("got %d requests (%+v), want %d", len(reqs), reqs, len(wantPaths))
	}
	for i, wp := range wantPaths {
		if reqs[i].path != wp {
			mu.Unlock()
			t.Fatalf("req[%d].path = %q, want %q", i, reqs[i].path, wp)
		}
		if reqs[i].auth != "Bearer "+secret {
			mu.Unlock()
			t.Fatalf("req[%d].auth mismatch", i)
		}
	}
	mu.Unlock()

	// Verify secret redaction in HTTP error bodies.
	hc := ctrl.(*hetznerController)
	_, err = hc.doJSON(ctx, http.MethodPost, "/fail", nil)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected HTTP 401 error with redacted token, got: %v", err)
	}
}

func TestProxmoxController(t *testing.T) {
	type captured struct {
		method string
		path   string
		auth   string
		body   string
	}
	var mu sync.Mutex
	var reqs []captured

	const token = "root@pam!vigil=deadbeef-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, captured{
			method: r.Method,
			path:   r.URL.Path,
			auth:   r.Header.Get("Authorization"),
			body:   string(b),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"UPID:pve1:0001"}`))
	}))
	defer srv.Close()

	ctrl := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: token,
		Endpoint: srv.URL,
	})
	if ctrl.ProviderName() != "proxmox" {
		t.Fatalf("ProviderName = %q", ctrl.ProviderName())
	}

	ctx := context.Background()
	node := core.NodeInfo{ID: "vm100", Name: "db-1", CloudInstanceID: "pve1/qemu/100"}

	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatalf("FirewallLock: %v", err)
	}
	snap, err := ctrl.Snapshot(ctx, node)
	if err != nil || !strings.Contains(snap, "UPID:pve1:0001") {
		t.Fatalf("Snapshot = (%q, %v)", snap, err)
	}
	if err := ctrl.PowerOff(ctx, node); err != nil {
		t.Fatalf("PowerOff: %v", err)
	}
	if err := ctrl.Suspend(ctx, node); err != nil {
		t.Fatalf("Suspend: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []struct{ method, path string }{
		{http.MethodPut, "/api2/json/nodes/pve1/qemu/100/firewall/options"},
		{http.MethodPost, "/api2/json/nodes/pve1/qemu/100/snapshot"},
		{http.MethodPost, "/api2/json/nodes/pve1/qemu/100/status/stop"},
		{http.MethodPost, "/api2/json/nodes/pve1/qemu/100/status/suspend"},
	}
	if len(reqs) != len(want) {
		t.Fatalf("got %d reqs, want %d", len(reqs), len(want))
	}
	for i, w := range want {
		if reqs[i].method != w.method || reqs[i].path != w.path {
			t.Fatalf("req[%d] = %s %s, want %s %s", i, reqs[i].method, reqs[i].path, w.method, w.path)
		}
		if reqs[i].auth != "PVEAPIToken="+token {
			t.Fatalf("req[%d].auth mismatch", i)
		}
	}
}

func TestWebhookController(t *testing.T) {
	var mu sync.Mutex
	var actions []string
	var customHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p webhookPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		actions = append(actions, p.Action)
		customHeader = r.Header.Get("X-Vigil-Signature")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"snapshot_id":"wh-snap-42"}`))
	}))
	defer srv.Close()

	ctrl := New(config.CloudConfig{
		Provider:       "webhook",
		WebhookURL:     srv.URL,
		WebhookHeaders: map[string]string{"X-Vigil-Signature": "abc123"},
	})
	if ctrl.ProviderName() != "webhook" {
		t.Fatalf("ProviderName = %q", ctrl.ProviderName())
	}

	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "edge-1"}
	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatal(err)
	}
	snap, err := ctrl.Snapshot(ctx, node)
	if err != nil || snap != "wh-snap-42" {
		t.Fatalf("Snapshot = (%q, %v)", snap, err)
	}
	if err := ctrl.PowerOff(ctx, node); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Suspend(ctx, node); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if customHeader != "abc123" {
		t.Fatalf("customHeader = %q, want abc123", customHeader)
	}
	want := strings.Join([]string{"firewall_lock", "snapshot", "power_off", "suspend"}, ",")
	if got := strings.Join(actions, ","); got != want {
		t.Fatalf("actions = %s, want %s", got, want)
	}
}

func TestHetznerFirewallScopedOverrideAndStrictValidation(t *testing.T) {
	var mu sync.Mutex
	var paths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == "/firewalls/42" {
			// Shared firewall covering two servers.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"firewall":{"id":42,"apply_to":[{"type":"server","server":{"id":12345}},{"type":"server","server":{"id":67890}}]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":{"id":1}}`))
	}))
	defer srv.Close()

	ctx := context.Background()

	// 1. Even when cfg.InstanceID == node.CloudInstanceID, FirewallScopedOverride==false MUST check
	// isFirewallScopedToServer and refuse to wipe the shared firewall (falling back to POST /firewalls).
	ctrlNoOverride := New(config.CloudConfig{
		Provider:               "hetzner",
		APIToken:               "tok",
		Endpoint:               srv.URL,
		InstanceID:             "12345",
		FirewallID:             "42",
		FirewallScopedOverride: false,
	})
	if err := ctrlNoOverride.FirewallLock(ctx, core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err != nil {
		t.Fatalf("FirewallLock(no override, matching instance): %v", err)
	}
	// Empty node.CloudInstanceID must ALSO check isFirewallScopedToServer.
	if err := ctrlNoOverride.FirewallLock(ctx, core.NodeInfo{ID: "n1", CloudInstanceID: ""}); err != nil {
		t.Fatalf("FirewallLock(no override, empty node instance): %v", err)
	}

	// 2. Explicit FirewallScopedOverride==true bypasses GET /firewalls/42 and calls set_rules directly.
	ctrlOverride := New(config.CloudConfig{
		Provider:               "hetzner",
		APIToken:               "tok",
		Endpoint:               srv.URL,
		InstanceID:             "12345",
		FirewallID:             "42",
		FirewallScopedOverride: true,
	})
	if err := ctrlOverride.FirewallLock(ctx, core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err != nil {
		t.Fatalf("FirewallLock(explicit override): %v", err)
	}

	mu.Lock()
	wantPaths := []string{
		"GET /firewalls/42",
		"POST /firewalls",
		"GET /firewalls/42",
		"POST /firewalls",
		"POST /firewalls/42/actions/set_rules",
	}
	if strings.Join(paths, ",") != strings.Join(wantPaths, ",") {
		mu.Unlock()
		t.Fatalf("paths = %v, want %v", paths, wantPaths)
	}
	pathsBeforeInvalid := len(paths)
	mu.Unlock()

	// 3. Invalid server/firewall IDs must be rejected BEFORE any HTTP call.
	for _, badInst := range []string{"123/../999", "abc", "123?foo=bar", "123 456", "-1"} {
		badNode := core.NodeInfo{ID: "n-bad", CloudInstanceID: badInst}
		if err := ctrlNoOverride.PowerOff(ctx, badNode); err == nil {
			t.Fatalf("expected PowerOff(%q) rejected", badInst)
		}
		if _, err := ctrlNoOverride.Snapshot(ctx, badNode); err == nil {
			t.Fatalf("expected Snapshot(%q) rejected", badInst)
		}
		if err := ctrlNoOverride.FirewallLock(ctx, badNode); err == nil {
			t.Fatalf("expected FirewallLock(%q) rejected", badInst)
		}
	}
	ctrlBadFW := New(config.CloudConfig{
		Provider:   "hetzner",
		APIToken:   "tok",
		Endpoint:   srv.URL,
		FirewallID: "42/../99",
	})
	if err := ctrlBadFW.FirewallLock(ctx, core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err == nil {
		t.Fatal("expected invalid FirewallID rejected")
	}
	mu.Lock()
	if len(paths) != pathsBeforeInvalid {
		mu.Unlock()
		t.Fatalf("invalid IDs triggered unexpected HTTP calls: %v", paths[pathsBeforeInvalid:])
	}
	mu.Unlock()
}

func TestProxmoxStrictValidation(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"ok"}`))
	}))
	defer srv.Close()

	ctrl := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: "root@pam!vigil=secret",
		Endpoint: srv.URL,
	})
	ctx := context.Background()

	for _, bad := range []string{
		"../evil/qemu/100",
		"../100",
		"./100",
		"pve1/qemu/100?x=1",
		"pve1/qemu/abc",
		"pve1;id/qemu/100",
		"pve1/unknown/100",
		"pve 1/qemu/100",
		"pve1/qemu/-100",
	} {
		if err := ctrl.PowerOff(ctx, core.NodeInfo{ID: "n", CloudInstanceID: bad}); err == nil {
			t.Fatalf("expected proxmox target %q rejected", bad)
		}
	}
	if calls != 0 {
		t.Fatalf("invalid proxmox targets triggered %d HTTP calls, want 0", calls)
	}

	// Valid LXC and shorthand 2-part target must succeed.
	if err := ctrl.PowerOff(ctx, core.NodeInfo{ID: "n", CloudInstanceID: "pve-node_1.local/lxc/205"}); err != nil {
		t.Fatalf("valid lxc target failed: %v", err)
	}
	if err := ctrl.Suspend(ctx, core.NodeInfo{ID: "n", CloudInstanceID: "pve1/105"}); err != nil {
		t.Fatalf("valid shorthand target failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("valid proxmox calls = %d, want 2", calls)
	}
}

func TestWebhookHMACSignature(t *testing.T) {
	const secret = "webhook-hmac-top-secret"
	var mu sync.Mutex
	var gotSig string
	var gotTS string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotSig = r.Header.Get("X-Vigil-Signature-256")
		gotTS = r.Header.Get("X-Vigil-Timestamp")
		gotBody = b
		mu.Unlock()
		if r.URL.Path == "/err" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("leaked " + secret))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	ctrl := New(config.CloudConfig{
		Provider:      "webhook",
		WebhookURL:    srv.URL + "/hook",
		WebhookSecret: secret,
	})
	if err := ctrl.FirewallLock(context.Background(), core.NodeInfo{ID: "n1", Name: "edge"}); err != nil {
		t.Fatalf("FirewallLock: %v", err)
	}

	mu.Lock()
	tsSec, tsErr := strconv.ParseInt(gotTS, 10, 64)
	if tsErr != nil || tsSec <= 0 {
		mu.Unlock()
		t.Fatalf("X-Vigil-Timestamp = %q, want valid Unix seconds (err=%v)", gotTS, tsErr)
	}
	if diff := time.Since(time.Unix(tsSec, 0)); diff < -10*time.Second || diff > 10*time.Second {
		mu.Unlock()
		t.Fatalf("X-Vigil-Timestamp %d too far from now (diff=%v)", tsSec, diff)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(gotTS))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		mu.Unlock()
		t.Fatalf("X-Vigil-Signature-256 = %q, want %q", gotSig, wantSig)
	}
	// Ensure legacy body-only HMAC does not match timestamp-bound signature.
	legacyMac := hmac.New(sha256.New, []byte(secret))
	_, _ = legacyMac.Write(gotBody)
	if gotSig == "sha256="+hex.EncodeToString(legacyMac.Sum(nil)) {
		mu.Unlock()
		t.Fatal("X-Vigil-Signature-256 must bind X-Vigil-Timestamp, not sign body alone")
	}
	mu.Unlock()

	// Without WebhookSecret, signature header must be absent while X-Vigil-Timestamp is still sent.
	ctrlUnsigned := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: srv.URL + "/hook",
	})
	if err := ctrlUnsigned.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err != nil {
		t.Fatalf("unsigned PowerOff: %v", err)
	}
	mu.Lock()
	if gotSig != "" {
		mu.Unlock()
		t.Fatalf("expected empty X-Vigil-Signature-256 when WebhookSecret is empty, got %q", gotSig)
	}
	if gotTS == "" {
		mu.Unlock()
		t.Fatal("expected non-empty X-Vigil-Timestamp even when WebhookSecret is empty")
	}
	mu.Unlock()

	// Error response must redact WebhookSecret.
	ctrlErr := New(config.CloudConfig{
		Provider:      "webhook",
		WebhookURL:    srv.URL + "/err",
		WebhookSecret: secret,
	})
	err := ctrlErr.PowerOff(context.Background(), core.NodeInfo{ID: "n1"})
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected error with redacted webhook secret, got %v", err)
	}
}

func TestCloudControllerBlocksMetadataSSRF(t *testing.T) {
	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "12345"}

	blockedURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://[fe80::1]/",
		"http://0.0.0.0/",
	}

	for _, u := range blockedURLs {
		// Webhook controller via New(...)
		wh := New(config.CloudConfig{
			Provider:   "webhook",
			WebhookURL: u,
		})
		if err := wh.PowerOff(ctx, node); err == nil || !strings.Contains(err.Error(), "egress SSRF blocked") {
			t.Fatalf("webhook(%s): expected egress SSRF blocked error, got: %v", u, err)
		}

		// Hetzner controller via NewWithClient(cfg, &http.Client{})
		hz := NewWithClient(config.CloudConfig{
			Provider: "hetzner",
			APIToken: "tok",
			Endpoint: u,
		}, &http.Client{})
		if err := hz.PowerOff(ctx, node); err == nil || !strings.Contains(err.Error(), "egress SSRF blocked") {
			t.Fatalf("hetzner(%s): expected egress SSRF blocked error, got: %v", u, err)
		}

		// Proxmox controller via New(...)
		px := New(config.CloudConfig{
			Provider:   "proxmox",
			APIToken:   "root@pam!t=secret",
			Endpoint:   u,
			InstanceID: "pve1/100",
		})
		if err := px.PowerOff(ctx, core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "pve1/100"}); err == nil || !strings.Contains(err.Error(), "egress SSRF blocked") {
			t.Fatalf("proxmox(%s): expected egress SSRF blocked error, got: %v", u, err)
		}
	}
}
