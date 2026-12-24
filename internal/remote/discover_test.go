package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"vigil/internal/core"
)

func TestParseVigilTokenOutput(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		wantURL   string
		wantToken string
		wantOK    bool
	}{
		{
			name: "standard vigil token output",
			in: "Web UI URL:  http://127.0.0.1:9090\n" +
				"Access Token: abc123def456\n" +
				"SSH Tunnel:  ssh -L 9090:127.0.0.1:9090 <user>@<server-ip>\n",
			wantURL:   "http://127.0.0.1:9090",
			wantToken: "abc123def456",
			wantOK:    true,
		},
		{
			name:      "https and wildcard bind address normalized to loopback",
			in:        "Web UI URL: https://0.0.0.0:9443/\nAccess Token: tok-9443\n",
			wantURL:   "https://127.0.0.1:9443",
			wantToken: "tok-9443",
			wantOK:    true,
		},
		{
			name:      "empty host port listen normalized",
			in:        "Web UI URL: http://:8088\nAccess Token: tok-8088\n",
			wantURL:   "http://127.0.0.1:8088",
			wantToken: "tok-8088",
			wantOK:    true,
		},
		{
			name:      "ipv6 wildcard normalized to loopback",
			in:        "Web UI URL: http://[::]:9090\nAccess Token: tok-v6\n",
			wantURL:   "http://[::1]:9090",
			wantToken: "tok-v6",
			wantOK:    true,
		},
		{
			name:      "ansi escape codes stripped",
			in:        "\x1b[32mWeb UI URL:\x1b[0m http://127.0.0.1:9090\n\x1b[1mAccess Token:\x1b[0m clean-token\n",
			wantURL:   "http://127.0.0.1:9090",
			wantToken: "clean-token",
			wantOK:    true,
		},
		{
			name:      "missing url falls back to default loopback",
			in:        "Access Token: only-token\n",
			wantURL:   DefaultRemoteURL,
			wantToken: "only-token",
			wantOK:    true,
		},
		{
			name:   "missing token fails",
			in:     "Web UI URL: http://127.0.0.1:9090\n",
			wantOK: false,
		},
		{
			name:   "empty output fails",
			in:     "",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, tok, ok := ParseVigilTokenOutput(tc.in)
			if ok != tc.wantOK || u != tc.wantURL || tok != tc.wantToken {
				t.Fatalf("ParseVigilTokenOutput() = (%q, %q, %v), want (%q, %q, %v)",
					u, tok, ok, tc.wantURL, tc.wantToken, tc.wantOK)
			}
		})
	}
}

func TestProbeAndPairDynamicManualAndNotInstalled(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")
	const hubToken = "live-hub-bearer-token"

	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+hubToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		if r.URL.Path == "/api/overview" {
			_ = json.NewEncoder(w).Encode(Overview{
				NodeName:        "prod-eu-hub",
				Role:            core.RoleHub,
				Status:          core.SurvivalOK,
				NodeCount:       3,
				OnlineNodes:     3,
				ActiveIncidents: 2,
				DailySpendUSD:   0.42,
				DailyBudgetUSD:  5.0,
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer hubSrv.Close()

	// 1. Happy path: dynamic token fetch + auto-naming from Hub's node_name.
	sshSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
		ExecHandler: func(cmd string) (string, uint32) {
			if strings.Contains(cmd, "vigil version") {
				return "◎ vigil v0.3.2 (abc1234, 2026-12-24)\n", 0
			}
			if strings.Contains(cmd, "vigil token") {
				return fmt.Sprintf("Web UI URL:  %s\nAccess Token: %s\n", hubSrv.URL, hubToken), 0
			}
			return "", 1
		},
	})
	khPath := writeKnownHostsForTest(t, sshSrv.Addr, sshSrv.HostKey)

	var statuses []string
	prof, ov, err := ProbeAndPair(context.Background(), PairOptions{
		Target:             fmt.Sprintf("ops@%s", sshSrv.Addr),
		IdentityFile:       keyPath,
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
		OnStatus: func(msg string) {
			statuses = append(statuses, msg)
		},
	})
	if err != nil {
		t.Fatalf("ProbeAndPair dynamic: %v", err)
	}
	if prof.Name != "prod-eu-hub" {
		t.Fatalf("auto-named profile = %q, want prod-eu-hub", prof.Name)
	}
	if prof.TokenMode != TokenModeDynamic || prof.AuthToken != "" {
		t.Fatalf("expected dynamic mode with empty persisted AuthToken, got mode=%q tok=%q", prof.TokenMode, prof.AuthToken)
	}
	if prof.HostKeyFP != sshSrv.HostKeyFP {
		t.Fatalf("pinned HostKeyFP = %q, want %q", prof.HostKeyFP, sshSrv.HostKeyFP)
	}
	if prof.LastHubVersion != "v0.3.2" {
		t.Fatalf("LastHubVersion = %q, want v0.3.2", prof.LastHubVersion)
	}
	if ov.NodeName != "prod-eu-hub" || ov.OnlineNodes != 3 || ov.Version != "v0.3.2" {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	if len(statuses) == 0 {
		t.Fatal("expected OnStatus callbacks during ProbeAndPair")
	}

	// 2. Fallback to ManualTokenFn -> TokenMode="cached".
	noSudoSSH := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
		ExecHandler: func(cmd string) (string, uint32) {
			if strings.Contains(cmd, "vigil version") {
				return "◎ vigil v0.3.2 (abc1234, 2026-12-24)\n", 0
			}
			// Simulate sudo -n unavailable / permission denied.
			return "", 1
		},
	})
	noSudoKH := writeKnownHostsForTest(t, noSudoSSH.Addr, noSudoSSH.HostKey)

	manualCalled := false
	cachedProf, _, err := ProbeAndPair(context.Background(), PairOptions{
		Target:             fmt.Sprintf("ops@%s", noSudoSSH.Addr),
		Name:               "custom-hub",
		RemoteURL:          hubSrv.URL,
		IdentityFile:       keyPath,
		KnownHostsPath:     noSudoKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		ManualTokenFn: func(remoteURL string) (string, error) {
			manualCalled = true
			if remoteURL != hubSrv.URL {
				t.Errorf("ManualTokenFn got url %q, want %q", remoteURL, hubSrv.URL)
			}
			return hubToken, nil
		},
	})
	if err != nil {
		t.Fatalf("ProbeAndPair manual fallback: %v", err)
	}
	if !manualCalled {
		t.Fatal("expected ManualTokenFn to be called")
	}
	if cachedProf.Name != "custom-hub" || cachedProf.TokenMode != TokenModeCached || cachedProf.AuthToken != hubToken {
		t.Fatalf("unexpected cached profile: %+v", cachedProf)
	}

	// 3. vigil not installed -> ErrVigilNotInstalled.
	noVigilSSH := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		ExecHandler: func(cmd string) (string, uint32) {
			return "", 127
		},
	})
	noVigilKH := writeKnownHostsForTest(t, noVigilSSH.Addr, noVigilSSH.HostKey)

	_, _, err = ProbeAndPair(context.Background(), PairOptions{
		Target:             fmt.Sprintf("ops@%s", noVigilSSH.Addr),
		IdentityFile:       keyPath,
		KnownHostsPath:     noVigilKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if !errors.Is(err, ErrVigilNotInstalled) {
		t.Fatalf("expected ErrVigilNotInstalled, got %v", err)
	}
}
