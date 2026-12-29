package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/store"
)

func TestInstallScriptURLForVersion(t *testing.T) {
	cases := []struct {
		ver  string
		want string
	}{
		{"v0.5.3", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v0.5.3/scripts/install.sh"},
		{" v1.2.3-rc.1 ", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v1.2.3-rc.1/scripts/install.sh"},
		{"v0.5.3.build1", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v0.5.3.build1/scripts/install.sh"},
		{"", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"   ", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"dev", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"DEV", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"0.5.3", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"v0.5", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"v0.5.3/../main", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"v0.5.3-..", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"v0.5.3;rm -rf /", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
	}
	for _, tc := range cases {
		if got := installScriptURLForVersion(tc.ver); got != tc.want {
			t.Errorf("installScriptURLForVersion(%q) = %q, want %q", tc.ver, got, tc.want)
		}
	}
}

func TestCreateNodeTokenPinsInstallScriptToBuildVersion(t *testing.T) {
	for _, tc := range []struct {
		name         string
		buildVersion string
		wantURL      string
	}{
		{
			name:         "pinned_semver",
			buildVersion: "v0.5.3",
			wantURL:      "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v0.5.3/scripts/install.sh",
		},
		{
			name:         "pinned_prerelease",
			buildVersion: "v1.2.3-rc.1",
			wantURL:      "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v1.2.3-rc.1/scripts/install.sh",
		},
		{
			name:         "dev_fallback_to_main",
			buildVersion: "dev",
			wantURL:      "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh",
		},
		{
			name:         "empty_fallback_to_main",
			buildVersion: "",
			wantURL:      "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Web.AuthToken = "pin-tok"
			cfg.Hub.URL = "wss://hub.example.com:8443"

			srv := New(Deps{
				Config:         cfg,
				BuildVersion:   tc.buildVersion,
				HubDispatcher:  &fakeHub{},
				HubFingerprint: "SHA256:hub-fp",
			})
			defer srv.Close()

			req := httptest.NewRequest(http.MethodPost, "/api/nodes/token", strings.NewReader(`{"name":"edge-pin"}`))
			req.Header.Set("Authorization", "Bearer pin-tok")
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
			}
			var out map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			cmd, _ := out["command"].(string)
			wantPrefix := "curl -fsSL " + tc.wantURL + " | sudo sh -s -- --join "
			if !strings.HasPrefix(cmd, wantPrefix) {
				t.Fatalf("command = %q, want prefix %q", cmd, wantPrefix)
			}
		})
	}
}

func TestCreateNodeTokenOneCommandParityAndWSS(t *testing.T) {
	cases := []struct {
		name       string
		autoTLS    bool
		tlsCert    string
		wantScheme string
	}{
		{
			name:       "AutoTLS enabled uses wss over loopback HTTP",
			autoTLS:    true,
			wantScheme: "wss://",
		},
		{
			name:       "explicit Hub TLSCertPath uses wss over loopback HTTP",
			autoTLS:    false,
			tlsCert:    "/etc/vigil/hub.crt",
			wantScheme: "wss://",
		},
		{
			name:       "no Hub TLS falls back to ws over HTTP",
			autoTLS:    false,
			tlsCert:    "",
			wantScheme: "ws://",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Web.AuthToken = "join-tok"
			cfg.Hub.URL = ""
			cfg.Hub.Listen = "0.0.0.0:8443"
			cfg.Hub.AutoTLS = tc.autoTLS
			cfg.Hub.TLSCertPath = tc.tlsCert

			srv := New(Deps{
				Config:         cfg,
				HubDispatcher:  &fakeHub{},
				HubFingerprint: "SHA256:hub-fp-test",
			})
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/token", "join-tok", map[string]string{"name": "edge-01"})
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d, want 200", resp.StatusCode)
			}
			hubURL, _ := out["hub_url"].(string)
			cmd, _ := out["command"].(string)
			if !strings.HasPrefix(hubURL, tc.wantScheme) {
				t.Fatalf("hub_url=%q, want prefix %q", hubURL, tc.wantScheme)
			}
			wantPrefix := "curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sudo sh -s -- --join "
			if !strings.HasPrefix(cmd, wantPrefix) {
				t.Fatalf("command=%q, want prefix %q", cmd, wantPrefix)
			}
			if !strings.Contains(cmd, "--token 'tok-edge-01'") ||
				!strings.Contains(cmd, "--node-name 'edge-01'") ||
				!strings.Contains(cmd, "--hub-fp 'SHA256:hub-fp-test'") {
				t.Fatalf("command missing expected join flags: %q", cmd)
			}
		})
	}
}

func TestCreateNodeTokenIncludesTLSFPAndLoopbackWarning(t *testing.T) {
	dataDir := t.TempDir()
	_, _, caFP, err := hub.EnsureAutoTLS(filepath.Join(dataDir, "tls"), []string{"hub.example.com"})
	if err != nil {
		t.Fatalf("EnsureAutoTLS: %v", err)
	}

	// Case 1: Configured hub.url -> no warning, includes --hub-fp and --tls-fp.
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	cfg.Web.AuthToken = "tok-r4"
	cfg.Hub.URL = "wss://hub.example.com:8443"
	cfg.Hub.AutoTLS = true

	srv := New(Deps{
		Config:         cfg,
		HubDispatcher:  &fakeHub{},
		HubFingerprint: "SHA256:hubed25519fp",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/token", "tok-r4", map[string]string{"name": "prod-eu-1"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	cmdStr, _ := payload["command"].(string)
	if !strings.Contains(cmdStr, " --tls-fp "+shellQuote(caFP)) {
		t.Fatalf("expected --tls-fp %s in join command, got: %s", shellQuote(caFP), cmdStr)
	}
	if payload["tls_fp"] != caFP {
		t.Fatalf("expected tls_fp=%q, got %v", caFP, payload["tls_fp"])
	}
	if _, hasWarn := payload["warning"]; hasWarn {
		t.Fatalf("unexpected warning when hub.url is configured: %v", payload["warning"])
	}

	// Case 2: Unset hub.url accessed over loopback -> warning included alongside --tls-fp.
	cfg2 := config.DefaultConfig()
	cfg2.DataDir = dataDir
	cfg2.Web.AuthToken = "tok-r4-warn"
	cfg2.Hub.URL = ""
	cfg2.Hub.AutoTLS = true

	srv2 := New(Deps{
		Config:         cfg2,
		HubDispatcher:  &fakeHub{},
		HubFingerprint: "SHA256:hubed25519fp",
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	resp2 := doReq(t, http.MethodPost, ts2.URL+"/api/nodes/token", "tok-r4-warn", map[string]string{"name": "prod-eu-2"})
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp2.StatusCode)
	}
	var payload2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&payload2); err != nil {
		t.Fatal(err)
	}
	warn, _ := payload2["warning"].(string)
	if !strings.Contains(strings.ToLower(warn), "loopback") || !strings.Contains(warn, "hub.url") {
		t.Fatalf("expected loopback hub.url warning, got %q", warn)
	}
	cmdStr2, _ := payload2["command"].(string)
	if !strings.Contains(cmdStr2, " --tls-fp "+shellQuote(caFP)) {
		t.Fatalf("expected --tls-fp %s in join command, got: %s", shellQuote(caFP), cmdStr2)
	}
}

type countingJoinHub struct {
	fakeHub
	calls atomic.Int32
}

func (h *countingJoinHub) CreateJoinToken(nodeName string) (string, error) {
	h.calls.Add(1)
	return h.fakeHub.CreateJoinToken(nodeName)
}

func TestCreateNodeTokenRejectsSpoofedHostHeader(t *testing.T) {
	postTokenWithHost := func(t *testing.T, srv *Server, authToken, hostHeader string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/nodes/token", strings.NewReader(`{"name":"edge-1"}`))
		req.Host = hostHeader
		req.Header.Set("Authorization", "Bearer "+authToken)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w, out
	}

	// 1. Empty hub.url with wildcard Hub.Listen=0.0.0.0:8443 and loopback Web.Listen=127.0.0.1:8080.
	hub1 := &countingJoinHub{}
	cfg1 := config.DefaultConfig()
	cfg1.Web.AuthToken = "host-sec-tok"
	cfg1.Hub.URL = ""
	cfg1.Hub.Listen = "0.0.0.0:8443"
	cfg1.Web.Listen = "127.0.0.1:8080"
	srv1 := New(Deps{Config: cfg1, HubDispatcher: hub1})
	defer srv1.Close()

	for _, badHost := range []string{
		"evil.attacker.tld",
		"evil.attacker.tld:8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"127.0.0.1' && curl evil #",
		"localhost;id",
		"127.0.0.1:8080 evil",
		"127.0.0.1:badport",
		"",
	} {
		w, out := postTokenWithHost(t, srv1, "host-sec-tok", badHost)
		if w.Code != http.StatusBadRequest {
			t.Errorf("Host=%q: status = %d, want 400 (body=%+v)", badHost, w.Code, out)
			continue
		}
		errMsg, _ := out["error"].(string)
		if errMsg != untrustedJoinHostErrMsg {
			t.Errorf("Host=%q: error = %q, want %q", badHost, errMsg, untrustedJoinHostErrMsg)
		}
	}
	if calls := hub1.calls.Load(); calls != 0 {
		t.Fatalf("CreateJoinToken was called %d times on rejected untrusted Host headers, want 0", calls)
	}

	// Loopback hosts remain allowed with loopback warning.
	for _, okLoopback := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080"} {
		w, out := postTokenWithHost(t, srv1, "host-sec-tok", okLoopback)
		if w.Code != http.StatusOK {
			t.Fatalf("loopback Host=%q: status = %d, want 200 (body=%+v)", okLoopback, w.Code, out)
		}
		if warn, _ := out["warning"].(string); !strings.Contains(warn, "loopback") {
			t.Fatalf("loopback Host=%q: expected loopback warning, got %+v", okLoopback, out)
		}
	}

	// 2. Explicit non-wildcard Hub.Listen or Web.Listen host matches cleanly without loopback warning.
	cfg2 := config.DefaultConfig()
	cfg2.Web.AuthToken = "listen-match-tok"
	cfg2.Hub.URL = ""
	cfg2.Hub.Listen = "10.20.30.40:8443"
	cfg2.Web.Listen = "hub.internal.lan:8080"
	srv2 := New(Deps{Config: cfg2, HubDispatcher: &countingJoinHub{}})
	defer srv2.Close()

	wHubIP, outHubIP := postTokenWithHost(t, srv2, "listen-match-tok", "10.20.30.40:8080")
	if wHubIP.Code != http.StatusOK || !strings.Contains(outHubIP["hub_url"].(string), "10.20.30.40:8443") {
		t.Fatalf("explicit Hub.Listen match failed: status=%d body=%+v", wHubIP.Code, outHubIP)
	}
	if _, hasWarn := outHubIP["warning"]; hasWarn {
		t.Fatalf("unexpected loopback warning for non-loopback Hub.Listen match: %+v", outHubIP)
	}

	wWebHost, outWebHost := postTokenWithHost(t, srv2, "listen-match-tok", "HUB.INTERNAL.LAN:8080")
	if wWebHost.Code != http.StatusOK || !strings.Contains(strings.ToLower(outWebHost["hub_url"].(string)), "hub.internal.lan:8443") {
		t.Fatalf("explicit Web.Listen match failed: status=%d body=%+v", wWebHost.Code, outWebHost)
	}

	wEvil2, _ := postTokenWithHost(t, srv2, "listen-match-tok", "evil.attacker.tld")
	if wEvil2.Code != http.StatusBadRequest {
		t.Fatalf("non-matching Host on explicit listen config: status=%d, want 400", wEvil2.Code)
	}

	// 3. Configured cfg.Hub.URL takes precedence and ignores r.Host completely.
	cfg3 := config.DefaultConfig()
	cfg3.Web.AuthToken = "configured-url-tok"
	cfg3.Hub.URL = "wss://real-hub.example.com:8443"
	srv3 := New(Deps{Config: cfg3, HubDispatcher: &countingJoinHub{}})
	defer srv3.Close()

	wCfg, outCfg := postTokenWithHost(t, srv3, "configured-url-tok", "evil.attacker.tld")
	if wCfg.Code != http.StatusOK || outCfg["hub_url"] != "wss://real-hub.example.com:8443" {
		t.Fatalf("configured hub.url should succeed and ignore r.Host: status=%d body=%+v", wCfg.Code, outCfg)
	}
}

func TestCreateNodeTokenIPv6BracketsAndHubPort(t *testing.T) {
	cases := []struct {
		name       string
		hostHeader string
		hubListen  string
		autoTLS    bool
		wantCode   int
		wantHubURL string
		wantWarn   bool
	}{
		{
			name:       "bare bracketed IPv6 loopback without port",
			hostHeader: "[::1]",
			hubListen:  "0.0.0.0:8443",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[::1]:8443",
			wantWarn:   true,
		},
		{
			name:       "bracketed IPv6 loopback with web port and AutoTLS",
			hostHeader: "[::1]:8080",
			hubListen:  "[::]:9443",
			autoTLS:    true,
			wantCode:   http.StatusOK,
			wantHubURL: "wss://[::1]:9443",
			wantWarn:   true,
		},
		{
			name:       "unbracketed IPv6 loopback",
			hostHeader: "::1",
			hubListen:  ":8443",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[::1]:8443",
			wantWarn:   true,
		},
		{
			name:       "explicit non-loopback IPv6 Hub.Listen match",
			hostHeader: "[fd00::1]",
			hubListen:  "[fd00::1]:8443",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[fd00::1]:8443",
			wantWarn:   false,
		},
		{
			name:       "bare IPv6 Hub.Listen without port falls back to 8443",
			hostHeader: "[::1]",
			hubListen:  "::1",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[::1]:8443",
			wantWarn:   true,
		},
		{
			name:       "double-bracketed IPv6 host rejected",
			hostHeader: "[[::1]]",
			hubListen:  "0.0.0.0:8443",
			autoTLS:    false,
			wantCode:   http.StatusBadRequest,
		},
		{
			name:       "double-bracketed IPv6 host with port rejected",
			hostHeader: "[[::1]]:8080",
			hubListen:  "0.0.0.0:8443",
			autoTLS:    false,
			wantCode:   http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Web.AuthToken = "ipv6-join-tok"
			cfg.Hub.URL = ""
			cfg.Hub.Listen = tc.hubListen
			cfg.Hub.AutoTLS = tc.autoTLS

			srv := New(Deps{Config: cfg, HubDispatcher: &countingJoinHub{}})
			defer srv.Close()

			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/nodes/token", strings.NewReader(`{"name":"edge-v6"}`))
			req.Host = tc.hostHeader
			req.Header.Set("Authorization", "Bearer ipv6-join-tok")
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantCode, w.Body.String())
			}
			if tc.wantCode != http.StatusOK {
				return
			}
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			hubURL, _ := out["hub_url"].(string)
			if hubURL != tc.wantHubURL {
				t.Fatalf("hub_url = %q, want %q", hubURL, tc.wantHubURL)
			}
			if strings.Contains(hubURL, "[[") || strings.Contains(hubURL, "]]") {
				t.Fatalf("hub_url contains double IPv6 brackets: %q", hubURL)
			}
			parsed, err := url.Parse(hubURL)
			if err != nil || parsed.Port() == "" || parsed.Hostname() == "" {
				t.Fatalf("url.Parse(%q) invalid: u=%+v err=%v", hubURL, parsed, err)
			}
			_, hasWarn := out["warning"]
			if hasWarn != tc.wantWarn {
				t.Fatalf("hasWarn = %v, want %v (body=%+v)", hasWarn, tc.wantWarn, out)
			}
		})
	}
}

// nonResolverStore wraps core.Store without exposing core.FingerprintResolverStore
// so both code paths of resolveNodeTamperIncidents are exercised.
type nonResolverStore struct {
	core.Store
}

func TestResolveNodeTamperIncidentsClosesMutedAndIgnored(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name        string
		wrapNonRes  bool
		viaHTTPPost bool
	}{
		{name: "fingerprint_resolver_store_direct", wrapNonRes: false, viaHTTPPost: false},
		{name: "non_resolver_store_direct", wrapNonRes: true, viaHTTPPost: false},
		{name: "http_unquarantine_fallback_store", wrapNonRes: false, viaHTTPPost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := store.NewMemoryStore()
			defer mem.Close()

			now := time.Now().UTC()
			if err := mem.UpsertNode(ctx, &core.NodeInfo{
				ID:        "node-muted",
				Name:      "node-muted",
				Status:    core.NodeStatusTampered,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}

			seed := []core.Incident{
				{ID: "i-log", NodeID: "node-muted", Source: "hub", Title: "LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "log_tampering:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-bin", NodeID: "node-muted", Source: "hub", Title: "BINARY_SHA256", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "binary_sha256:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-bin2", NodeID: "node-muted", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "binary_sha256_changed:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-id", NodeID: "node-muted", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "node_identity_tampered:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-disk", NodeID: "node-muted", Source: "survival", Title: "Muted disk", Severity: core.SeverityWarn, Status: core.IncidentStatusMuted, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
				{ID: "i-other", NodeID: "other-node", Source: "hub", Title: "Other tampered", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "log_tampering:other-node", CreatedAt: now, UpdatedAt: now},
			}
			for i := range seed {
				inc := seed[i]
				if err := mem.SaveIncident(ctx, &inc); err != nil {
					t.Fatal(err)
				}
			}

			var st core.Store = mem
			if tc.wrapNonRes {
				st = nonResolverStore{Store: mem}
				if _, isResolver := st.(core.FingerprintResolverStore); isResolver {
					t.Fatalf("nonResolverStore unexpectedly satisfies FingerprintResolverStore")
				}
			}

			if tc.viaHTTPPost {
				cfg := config.DefaultConfig()
				cfg.Web.AuthToken = "muted-unq-tok"
				srv := New(Deps{Config: cfg, Store: st})
				defer srv.Close()
				ts := httptest.NewServer(srv.Handler())
				defer ts.Close()

				resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/node-muted/unquarantine", "muted-unq-tok", nil)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("unquarantine status = %d, want 200", resp.StatusCode)
				}
			} else {
				resolved, err := resolveNodeTamperIncidents(ctx, st, "node-muted")
				if err != nil {
					t.Fatalf("resolveNodeTamperIncidents: %v", err)
				}
				if resolved != 4 {
					t.Fatalf("resolved = %d, want 4", resolved)
				}
			}

			for _, id := range []string{"i-log", "i-bin", "i-bin2", "i-id"} {
				inc, err := mem.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusResolved {
					t.Fatalf("tamper incident %s status = %q, want resolved", id, inc.Status)
				}
			}
			for _, id := range []string{"i-disk", "i-other"} {
				inc, err := mem.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusMuted {
					t.Fatalf("non-target incident %s status = %q, want muted", id, inc.Status)
				}
			}
		})
	}
}

type fakeUnquarantineHub struct {
	fakeHub
	mu      sync.Mutex
	calls   []string
	errByID map[string]error
	onCall  func(ctx context.Context, nodeID string) error
}

func (h *fakeUnquarantineHub) UnquarantineNode(ctx context.Context, nodeID string) error {
	h.mu.Lock()
	h.calls = append(h.calls, nodeID)
	err := h.errByID[nodeID]
	cb := h.onCall
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if cb != nil {
		return cb(ctx, nodeID)
	}
	return nil
}

func TestNodeUnquarantineStoreFallbackAndIncidents(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		nilHub bool
	}{
		{name: "hub_without_unquarantine_interface", nilHub: false},
		{name: "nil_hub", nilHub: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewMemoryStore()
			t.Cleanup(func() { _ = st.Close() })
			eb := bus.New()
			evCh, unsub := eb.Subscribe(16)
			defer unsub()

			cfg := config.DefaultConfig()
			cfg.NodeName = "de-hub-1"
			cfg.Role = core.RoleHub
			cfg.Web.AuthToken = "unq-secret-tok"

			now := time.Now().UTC()
			if err := st.UpsertNode(ctx, &core.NodeInfo{
				ID:        "msk-node-1",
				Name:      "msk-node-1",
				Status:    core.NodeStatusTampered,
				LastSeq:   8291,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.UpsertNode(ctx, &core.NodeInfo{
				ID:        "other-node",
				Name:      "other-node",
				Status:    core.NodeStatusTampered,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}

			seedIncs := []core.Incident{
				{ID: "inc-log", NodeID: "msk-node-1", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-bin", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "binary_sha256:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-bin-changed", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusResolving, Fingerprint: "binary_sha256_changed:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-ident", NodeID: "msk-node-1", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "node_identity_tampered:msk-node-1", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-disk", NodeID: "msk-node-1", Source: "survival", Title: "Disk pressure", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
				{ID: "inc-other", NodeID: "other-node", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:other-node", CreatedAt: now, UpdatedAt: now},
			}
			for i := range seedIncs {
				inc := seedIncs[i]
				if err := st.SaveIncident(ctx, &inc); err != nil {
					t.Fatal(err)
				}
			}

			deps := Deps{
				Config:   cfg,
				Store:    st,
				EventBus: eb,
			}
			if !tc.nilHub {
				deps.HubDispatcher = &fakeHub{}
			}
			srv := New(deps)
			defer srv.Close()
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/msk-node-1/unquarantine", "unq-secret-tok", nil)
			var body map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%+v)", resp.StatusCode, body)
			}
			if body["ok"] != true || body["node_id"] != "msk-node-1" || body["status"] != core.NodeStatusOffline {
				t.Fatalf("unexpected response body: %+v", body)
			}

			node, err := st.GetNode(ctx, "msk-node-1")
			if err != nil {
				t.Fatalf("GetNode: %v", err)
			}
			if node.Status != core.NodeStatusOffline {
				t.Fatalf("node status = %q, want %q", node.Status, core.NodeStatusOffline)
			}

			for _, id := range []string{"inc-log", "inc-bin", "inc-bin-changed", "inc-ident"} {
				inc, err := st.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusResolved {
					t.Fatalf("tamper incident %s status = %q, want %q", id, inc.Status, core.IncidentStatusResolved)
				}
			}
			for _, id := range []string{"inc-disk", "inc-other"} {
				inc, err := st.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusOpen {
					t.Fatalf("non-target incident %s status = %q, want %q", id, inc.Status, core.IncidentStatusOpen)
				}
			}

			other, err := st.GetNode(ctx, "other-node")
			if err != nil {
				t.Fatalf("GetNode(other-node): %v", err)
			}
			if other.Status != core.NodeStatusTampered {
				t.Fatalf("other-node status = %q, want %q", other.Status, core.NodeStatusTampered)
			}

			select {
			case ev := <-evCh:
				if ev.Type != "node_updated" || ev.NodeID != "msk-node-1" {
					t.Fatalf("unexpected bus event: %+v", ev)
				}
				if payload, ok := ev.Payload.(core.NodeInfo); !ok || payload.Status != core.NodeStatusOffline {
					t.Fatalf("unexpected bus event payload: %#v", ev.Payload)
				}
			case <-time.After(time.Second):
				t.Fatalf("timed out waiting for node_updated event on bus")
			}

			acts, err := st.ListActions(ctx, "", "msk-node-1", 10)
			if err != nil {
				t.Fatalf("ListActions: %v", err)
			}
			foundAudit := false
			for _, a := range acts {
				if a.ActionType == "node_unquarantine" && a.Status == core.ActionStatusApplied {
					foundAudit = true
					break
				}
			}
			if !foundAudit {
				t.Fatalf("expected node_unquarantine audit action, got %+v", acts)
			}
		})
	}
}

func TestNodeUnquarantineDelegatesToHubDispatcher(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	t.Cleanup(func() { _ = st.Close() })
	eb := bus.New()
	evCh, unsub := eb.Subscribe(8)
	defer unsub()

	now := time.Now().UTC()
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:        "edge-hub-1",
		Name:      "edge-hub-1",
		Status:    core.NodeStatusTampered,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	unqHub := &fakeUnquarantineHub{
		errByID: map[string]error{
			"missing-node": core.ErrNotFound,
			"boom-node":    errors.New("db failed with TOPSECRET token"),
		},
		onCall: func(ctx context.Context, nodeID string) error {
			n, err := st.GetNode(ctx, nodeID)
			if err != nil {
				return err
			}
			n.Status = core.NodeStatusOffline
			return st.UpsertNode(ctx, n)
		},
	}

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Web.AuthToken = "hub-unq-tok"

	srv := New(Deps{
		Config:        cfg,
		Store:         st,
		EventBus:      eb,
		HubDispatcher: unqHub,
		RedactorFn: func(s string) string {
			return strings.ReplaceAll(s, "TOPSECRET", "[REDACTED]")
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/edge-hub-1/unquarantine", "hub-unq-tok", map[string]any{})
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%+v)", resp.StatusCode, body)
	}
	if body["ok"] != true || body["node_id"] != "edge-hub-1" || body["status"] != core.NodeStatusOffline {
		t.Fatalf("unexpected body: %+v", body)
	}
	unqHub.mu.Lock()
	calls := append([]string(nil), unqHub.calls...)
	unqHub.mu.Unlock()
	if len(calls) != 1 || calls[0] != "edge-hub-1" {
		t.Fatalf("expected HubDispatcher.UnquarantineNode called with edge-hub-1, got %v", calls)
	}
	select {
	case ev := <-evCh:
		if ev.Type != "node_updated" || ev.NodeID != "edge-hub-1" {
			t.Fatalf("unexpected bus event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for node_updated event")
	}

	resp404 := doReq(t, http.MethodPost, ts.URL+"/api/nodes/missing-node/unquarantine", "hub-unq-tok", nil)
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("missing-node status = %d, want 404", resp404.StatusCode)
	}

	resp500 := doReq(t, http.MethodPost, ts.URL+"/api/nodes/boom-node/unquarantine", "hub-unq-tok", nil)
	var errBody map[string]any
	_ = json.NewDecoder(resp500.Body).Decode(&errBody)
	_ = resp500.Body.Close()
	if resp500.StatusCode != http.StatusInternalServerError {
		t.Fatalf("boom-node status = %d, want 500", resp500.StatusCode)
	}
	if msg, _ := errBody["error"].(string); strings.Contains(msg, "TOPSECRET") || !strings.Contains(msg, "[REDACTED]") {
		t.Fatalf("expected redacted 500 error, got %q", msg)
	}
}

func TestNodeUnquarantine404AndAuthCSRF(t *testing.T) {
	env := newTestEnv(t, "unq-auth-csrf-tok")
	ctx := context.Background()
	if err := env.store.UpsertNode(ctx, &core.NodeInfo{
		ID:        "tampered-csrf",
		Name:      "tampered-csrf",
		Status:    core.NodeStatusTampered,
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	resp404 := doReq(t, http.MethodPost, env.ts.URL+"/api/nodes/does-not-exist/unquarantine", "unq-auth-csrf-tok", nil)
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown node status = %d, want 404", resp404.StatusCode)
	}

	for _, tok := range []string{"", "wrong-token"} {
		resp := doReq(t, http.MethodPost, env.ts.URL+"/api/nodes/tampered-csrf/unquarantine", tok, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token=%q status = %d, want 401", tok, resp.StatusCode)
		}
	}

	loginResp := doReq(t, http.MethodPost, env.ts.URL+"/api/login", "", map[string]string{"token": "unq-auth-csrf-tok"})
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == authCookieName {
			cookie = c
			break
		}
	}
	_ = loginResp.Body.Close()
	if cookie == nil {
		t.Fatalf("expected auth cookie from /api/login")
	}

	serverURL, err := url.Parse(env.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	sameOrigin := serverURL.Scheme + "://" + serverURL.Host

	sendCookie := func(headers map[string]string, body string) int {
		t.Helper()
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		var req *http.Request
		var reqErr error
		if rdr != nil {
			req, reqErr = http.NewRequest(http.MethodPost, env.ts.URL+"/api/nodes/tampered-csrf/unquarantine", rdr)
		} else {
			req, reqErr = http.NewRequest(http.MethodPost, env.ts.URL+"/api/nodes/tampered-csrf/unquarantine", nil)
		}
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.AddCookie(cookie)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "cross-site",
		"Origin":         sameOrigin,
		"Content-Type":   "application/json",
	}, `{}`); code != http.StatusForbidden {
		t.Fatalf("cross-site CSRF status = %d, want 403", code)
	}

	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "http://evil.example.com",
		"Content-Type":   "application/json",
	}, `{}`); code != http.StatusForbidden {
		t.Fatalf("origin mismatch CSRF status = %d, want 403", code)
	}

	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
		"Content-Type":   "text/plain",
	}, `{}`); code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain CSRF status = %d, want 415", code)
	}

	stillTampered, err := env.store.GetNode(ctx, "tampered-csrf")
	if err != nil {
		t.Fatal(err)
	}
	if stillTampered.Status != core.NodeStatusTampered {
		t.Fatalf("node status mutated despite rejected CSRF/auth: got %q", stillTampered.Status)
	}

	if code := sendCookie(map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
		"Content-Type":   "application/json",
	}, `{}`); code != http.StatusOK {
		t.Fatalf("valid same-origin cookie request status = %d, want 200", code)
	}

	updated, err := env.store.GetNode(ctx, "tampered-csrf")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != core.NodeStatusOffline {
		t.Fatalf("node status after valid cookie unquarantine = %q, want %q", updated.Status, core.NodeStatusOffline)
	}
}

func TestV051BackendNodeScopedPortsServicesScanAndVulnScan(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	_ = st.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
		NodeID: "edge-remote-1",
		Ports: []core.PortExposure{
			{Proto: "tcp", Port: 9443, LocalAddr: "0.0.0.0", Service: "edge-api.service", Public: true},
		},
		Services: []core.ServiceStatus{
			{Name: "edge-api.service", Kind: "systemd", State: "active", Active: true, Healthy: true},
		},
		CollectedAt: time.Now().UTC(),
	})

	var scannedNodes []string
	var vulnScannedNodes []string

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-main"
	cfg.Web.AuthToken = "tok-v051-contracts"

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: evBus,
		PortsFn: func(_ context.Context) []core.PortExposure {
			return []core.PortExposure{{Proto: "tcp", Port: 9090, LocalAddr: "127.0.0.1", Service: "hub.service"}}
		},
		ServicesFn: func(_ context.Context) []core.ServiceStatus {
			return []core.ServiceStatus{{Name: "hub.service", Kind: "systemd", State: "active", Active: true, Healthy: true}}
		},
		ScanNodeFn: func(_ context.Context, nodeID string) error {
			scannedNodes = append(scannedNodes, nodeID)
			return nil
		},
		VulnScanNodeFn: func(_ context.Context, nodeID string) ([]core.VulnFinding, error) {
			vulnScannedNodes = append(vulnScannedNodes, nodeID)
			return []core.VulnFinding{
				{ID: "v-rem-1", NodeID: nodeID, CVE: "CVE-2026-1001", Pkg: "openssl", Service: "edge-api.service", CVSS: 8.5},
			}, nil
		},
	})
	defer srv.Close()

	reqAuth := func(method, path string, body any) *http.Response {
		var buf bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			buf = *bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr.Result()
	}

	// 1. Remote ports & services return remote snapshot (never Hub's local 9090/hub.service).
	respPorts := reqAuth(http.MethodGet, "/api/ports?node_id=edge-remote-1", nil)
	var remPorts []core.PortExposure
	_ = json.NewDecoder(respPorts.Body).Decode(&remPorts)
	respPorts.Body.Close()
	if len(remPorts) != 1 || remPorts[0].Port != 9443 {
		t.Fatalf("GET /api/ports?node_id=edge-remote-1 = %+v, want port 9443", remPorts)
	}

	// Unknown remote node returns empty [] cleanly (never Hub's local services!).
	respSvcsMissing := reqAuth(http.MethodGet, "/api/services?node_id=edge-missing", nil)
	var missingSvcs []core.ServiceStatus
	_ = json.NewDecoder(respSvcsMissing.Body).Decode(&missingSvcs)
	respSvcsMissing.Body.Close()
	if len(missingSvcs) != 0 {
		t.Fatalf("GET /api/services?node_id=edge-missing leaked Hub services: %+v", missingSvcs)
	}

	respSvcsRem := reqAuth(http.MethodGet, "/api/services?node_id=edge-remote-1", nil)
	var remSvcs []core.ServiceStatus
	_ = json.NewDecoder(respSvcsRem.Body).Decode(&remSvcs)
	respSvcsRem.Body.Close()
	if len(remSvcs) != 1 || remSvcs[0].Name != "edge-api.service" {
		t.Fatalf("GET /api/services?node_id=edge-remote-1 = %+v, want edge-api.service", remSvcs)
	}

	// 2. POST /api/scan and POST /api/vulns/scan honor {"node_id": "edge-remote-1"}.
	respScan := reqAuth(http.MethodPost, "/api/scan", map[string]string{"node_id": "edge-remote-1"})
	respScan.Body.Close()
	if respScan.StatusCode != http.StatusOK || len(scannedNodes) != 1 || scannedNodes[0] != "edge-remote-1" {
		t.Fatalf("POST /api/scan remote failed: status=%d scanned=%v", respScan.StatusCode, scannedNodes)
	}

	respVScan := reqAuth(http.MethodPost, "/api/vulns/scan", map[string]string{"node_id": "edge-remote-1"})
	respVScan.Body.Close()
	if respVScan.StatusCode != http.StatusOK || len(vulnScannedNodes) != 1 || vulnScannedNodes[0] != "edge-remote-1" {
		t.Fatalf("POST /api/vulns/scan remote failed: status=%d scanned=%v", respVScan.StatusCode, vulnScannedNodes)
	}
}
