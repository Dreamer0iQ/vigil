package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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
