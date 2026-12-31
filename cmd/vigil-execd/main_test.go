package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vigil/internal/actions"
	"vigil/internal/config"
	"vigil/internal/core"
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
	for _, want := range []string{"--socket", "--data-dir", "--allow-user", "deadman-revert"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("help output missing %q: %q", want, out.String())
		}
	}
}

func TestExecdFlagDefaultsAndOverrides(t *testing.T) {
	var out bytes.Buffer
	opts, helped, err := parseFlags([]string{
		"--socket", "/tmp/custom.sock",
		"--config", "/tmp/cfg.yaml",
		"--data-dir", "/tmp/execd-state",
		"--allow-uid", "999",
		"--socket-group", "staff",
		"--allow-root",
		"--fanotify=false",
	}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags err=%v helped=%v", err, helped)
	}
	if opts.SocketPath != "/tmp/custom.sock" || opts.ConfigPath != "/tmp/cfg.yaml" || opts.DataDir != "/tmp/execd-state" ||
		opts.AllowUID != 999 || opts.SocketGroup != "staff" || !opts.AllowRoot || opts.Fanotify {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}

	defOpts, _, err := parseFlags(nil, &out)
	if err != nil {
		t.Fatalf("default parseFlags: %v", err)
	}
	if defOpts.SocketPath != execd.DefaultSocketPath || defOpts.DataDir != defaultExecdDataDir ||
		defOpts.AllowUser != "vigil" || defOpts.SocketGroup != "vigil" || !defOpts.Fanotify {
		t.Fatalf("unexpected defaults: %+v", defOpts)
	}
}

func TestDeadmanRevertFlagParsingOrderings(t *testing.T) {
	var out bytes.Buffer

	// 1. Subcommand-first ordering: vigil-execd deadman-revert --config ... --data-dir ... <id>
	opts1, helped, err := parseFlags([]string{"deadman-revert", "--config", "/tmp/c.yaml", "--data-dir", "/tmp/d", "act-abc123"}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags subcommand-first err=%v helped=%v", err, helped)
	}
	if opts1.Subcommand != "deadman-revert" || opts1.ConfigPath != "/tmp/c.yaml" || opts1.DataDir != "/tmp/d" || opts1.DeadmanActID != "act-abc123" {
		t.Fatalf("unexpected subcommand-first opts: %+v", opts1)
	}

	// 2. systemd-run ordering from policy/journal.go: vigil-execd --config ... deadman-revert <id>
	opts2, helped, err := parseFlags([]string{"--config", "/tmp/c2.yaml", "deadman-revert", "act-def456"}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags systemd-run ordering err=%v helped=%v", err, helped)
	}
	if opts2.Subcommand != "deadman-revert" || opts2.ConfigPath != "/tmp/c2.yaml" || opts2.DataDir != defaultExecdDataDir || opts2.DeadmanActID != "act-def456" {
		t.Fatalf("unexpected systemd-run ordering opts: %+v", opts2)
	}

	// 3. Missing action_id returns error.
	if _, _, err := parseFlags([]string{"deadman-revert", "--data-dir", "/tmp/d"}, &out); err == nil {
		t.Fatal("expected error when deadman-revert action_id is missing")
	}
}

func TestDeadmanRevertSubcommandLocalExecution(t *testing.T) {
	dataDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "missing-config.yaml")

	var ufwDeletes int
	restore := actions.SetCmdHooks(
		func(file string) (string, error) {
			if file == "ufw" {
				return "/usr/sbin/ufw", nil
			}
			return "", os.ErrNotExist
		},
		func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "ufw" && len(args) > 0 && args[0] == "status" {
				return []byte("Status: active\n"), nil
			}
			if name == "ufw" && len(args) > 0 && args[0] == "delete" {
				ufwDeletes++
			}
			return []byte("ok"), nil
		},
	)
	t.Cleanup(restore)

	// Record an applied firewall_action and a confirmed firewall_action in the execd data dir.
	j := policy.NewJournal(dataDir, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	appliedRec, err := j.RecordAndArm(
		context.Background(), "inc-dm", "", "firewall_action", "203.0.113.77",
		map[string]any{"op": "block_ip", "ip": "203.0.113.77"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.77", "backend": "ufw"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm applied: %v", err)
	}
	confirmedRec, err := j.RecordAndArm(
		context.Background(), "inc-dm", "", "firewall_action", "203.0.113.78",
		map[string]any{"op": "block_ip", "ip": "203.0.113.78"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.78", "backend": "ufw"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm confirmed: %v", err)
	}
	if err := j.ConfirmAction(context.Background(), confirmedRec.ID); err != nil {
		t.Fatalf("ConfirmAction: %v", err)
	}

	// 1. Confirmed action MUST be refused without invoking ufw delete.
	var out, errBuf bytes.Buffer
	err = run([]string{"deadman-revert", "--config", cfgPath, "--data-dir", dataDir, confirmedRec.ID}, &out, &errBuf)
	if err == nil || !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for confirmed action, got %v", err)
	}
	if ufwDeletes != 0 {
		t.Fatalf("confirmed action triggered %d ufw deletes", ufwDeletes)
	}

	// 2. Applied action succeeds locally and invokes ufw delete.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"deadman-revert", "--config", cfgPath, "--data-dir", dataDir, appliedRec.ID}, &out, &errBuf); err != nil {
		t.Fatalf("deadman-revert applied action failed: %v", err)
	}
	if ufwDeletes != 1 || !strings.Contains(out.String(), "auto-reverted "+appliedRec.ID) {
		t.Fatalf("unexpected deadman-revert result: deletes=%d stdout=%q", ufwDeletes, out.String())
	}

	// 3. Re-running deadman-revert on the now auto_reverted action is a safe refusal.
	if err := run([]string{"--config", cfgPath, "--data-dir", dataDir, "deadman-revert", appliedRec.ID}, &out, &errBuf); !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected second deadman-revert refused with ErrActionNotUndoable, got %v", err)
	}
	rawSnap, err := os.ReadFile(filepath.Join(dataDir, "snapshots", appliedRec.ID+".json"))
	if err != nil || !strings.Contains(string(rawSnap), core.ActionStatusAutoReverted) {
		t.Fatalf("expected snapshot marked auto_reverted, got err=%v content=%s", err, string(rawSnap))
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
	cfg.Alerting.AlertWebhookURL = "https://203.0.113.200/hook"
	cfg.Cloud.Endpoint = "https://hub.example.invalid:8443" // domain ignored offline without DNS
	cfg.Database.Host = "198.51.100.88"

	guard := policy.NewGuard(cfg)
	seedProtectedInfraLiterals(guard, cfg)

	for _, ip := range []string{"198.51.100.77", "2001:db8::5", "203.0.113.200", "198.51.100.88"} {
		if err := guard.CheckAction("firewall_action", ip, map[string]any{
			"op": "block_ip",
			"ip": ip,
		}); !errors.Is(err, policy.ErrAntiLockout) {
			t.Fatalf("expected infra literal %s to be protected with ErrAntiLockout, got %v", ip, err)
		}
	}

	// Unrelated external attacker IP remains blockable.
	if err := guard.CheckAction("firewall_action", "198.51.100.99", map[string]any{
		"op": "block_ip",
		"ip": "198.51.100.99",
	}); err != nil {
		t.Fatalf("expected unrelated external IP allowed, got %v", err)
	}
}

func TestExecdStartupRevertsExpiredDeadmanAfterRegistryInit(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.NodeName = "execd-node-1"

	jSeed := policy.NewJournal(dataDir, nil, 5)
	jSeed.SetLocalNodeID(cfg.NodeName)
	jSeed.SetUseSystemdRun(false)
	jSeed.SetNowFunc(func() time.Time {
		return time.Now().UTC().Add(-15 * time.Minute)
	})
	rec, err := jSeed.RecordAndArm(
		context.Background(),
		"inc-expired-startup",
		cfg.NodeName,
		"firewall_action",
		"203.0.113.91",
		map[string]any{"op": "block_ip", "ip": "203.0.113.91"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.91", "backend": "ufw"},
		true,
	)
	jSeed.Close()
	if err != nil {
		t.Fatalf("RecordAndArm expired: %v", err)
	}

	var ufwDeletes int
	opts := execdOptions{
		ConfigPath: "/etc/vigil/config.yaml",
		DataDir:    dataDir,
	}
	_, _, journal, registry, reverted, rErr := initExecdCore(
		context.Background(), cfg, opts, dataDir,
		func(deps *execd.PrivilegedDeps) {
			deps.LookPath = func(file string) (string, error) {
				if file == "ufw" {
					return "/usr/sbin/ufw", nil
				}
				return "", os.ErrNotExist
			}
			deps.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "ufw" && len(args) > 0 && args[0] == "status" {
					return []byte("Status: active\n"), nil
				}
				if name == "ufw" && len(args) > 0 && args[0] == "delete" {
					ufwDeletes++
				}
				return []byte("ok"), nil
			}
		},
	)
	defer journal.Close()

	if rErr != nil {
		t.Fatalf("initExecdCore deadman sweep failed: %v", rErr)
	}
	if registry == nil {
		t.Fatal("expected non-nil PrivilegedRegistry")
	}
	if reverted != 1 || ufwDeletes != 1 {
		t.Fatalf("expected reverted=1 ufwDeletes=1 on startup, got reverted=%d ufwDeletes=%d", reverted, ufwDeletes)
	}
	rawSnap, err := os.ReadFile(filepath.Join(dataDir, "snapshots", rec.ID+".json"))
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if !strings.Contains(string(rawSnap), core.ActionStatusAutoReverted) {
		t.Fatalf("expected persisted snapshot status=%q, got:\n%s", core.ActionStatusAutoReverted, string(rawSnap))
	}
	if strings.Contains(string(rawSnap), `"status":"failed"`) {
		t.Fatalf("snapshot must not be marked failed on startup: %s", string(rawSnap))
	}
}
