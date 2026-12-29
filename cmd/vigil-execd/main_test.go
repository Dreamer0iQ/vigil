package main

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"

	"vigil/internal/config"
	"vigil/internal/execd"
	"vigil/internal/policy"
)

func TestExecdVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out.String(), "vigil-execd ") {
			t.Fatalf("run(%v) stdout = %q, want vigil-execd version", args, out.String())
		}
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"--help"}, &out, &errBuf); err != nil {
		t.Fatalf("run(--help) error: %v", err)
	}
	if !strings.Contains(out.String(), "--socket") || !strings.Contains(out.String(), "--allow-user") {
		t.Fatalf("help output missing expected flags: %q", out.String())
	}
}

func TestExecdFlagDefaultsAndOverrides(t *testing.T) {
	var out bytes.Buffer
	opts, helped, err := parseFlags([]string{
		"--socket", "/tmp/custom.sock",
		"--config", "/tmp/cfg.yaml",
		"--allow-uid", "999",
		"--socket-group", "staff",
		"--allow-root",
		"--fanotify=false",
	}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags err=%v helped=%v", err, helped)
	}
	if opts.SocketPath != "/tmp/custom.sock" || opts.ConfigPath != "/tmp/cfg.yaml" || opts.AllowUID != 999 || opts.SocketGroup != "staff" || !opts.AllowRoot || opts.Fanotify {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}

	defOpts, _, err := parseFlags(nil, &out)
	if err != nil {
		t.Fatalf("default parseFlags: %v", err)
	}
	if defOpts.SocketPath != execd.DefaultSocketPath || defOpts.AllowUser != "vigil" || defOpts.SocketGroup != "vigil" || !defOpts.Fanotify {
		t.Fatalf("unexpected defaults: %+v", defOpts)
	}
}

func TestExecdNonLinuxGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux guard applies only when GOOS != linux")
	}
	var out, errBuf bytes.Buffer
	err := run([]string{"--socket", "/tmp/test.sock"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "Linux hosts only") {
		t.Fatalf("expected Linux-only error, got %v", err)
	}
}

func TestSeedProtectedInfraLiteralsProtectsHubIP(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Hub.URL = "wss://198.51.100.77:8443/ws"
	cfg.Provider.BaseURL = "https://[2001:db8::5]:8443/v1"

	guard := policy.NewGuard(cfg)
	seedProtectedInfraLiterals(guard, cfg)

	if err := guard.CheckAction("firewall_action", "198.51.100.77", map[string]any{
		"op": "block_ip",
		"ip": "198.51.100.77",
	}); !errors.Is(err, policy.ErrAntiLockout) {
		t.Fatalf("expected Hub literal IPv4 to be protected with ErrAntiLockout, got %v", err)
	}
	if err := guard.CheckAction("firewall_action", "2001:db8::5", map[string]any{
		"op": "block_ip",
		"ip": "2001:db8::5",
	}); !errors.Is(err, policy.ErrAntiLockout) {
		t.Fatalf("expected infra literal IPv6 to be protected with ErrAntiLockout, got %v", err)
	}
}
