package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execsafe"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func TestCanonicalDescriptorsAndReversibility(t *testing.T) {
	descs := AllDescriptors()
	if len(descs) == 0 {
		t.Fatal("expected non-empty canonical descriptors")
	}
	if len(Metadata()) != len(descs) {
		t.Fatalf("Metadata length %d != AllDescriptors length %d", len(Metadata()), len(descs))
	}
	if !IsReversible("firewall_action") || !IsReversible("systemd_action") || !IsReversible("docker_action") {
		t.Fatal("expected firewall/systemd/docker actions reversible")
	}
	if IsReversible("kill_process") || IsReversible("patch_package") || IsReversible("clean_cache") || IsReversible("systemd_restart") || IsReversible("docker_restart") || IsReversible("unknown_custom") {
		t.Fatal("expected irreversible/unknown action types to return false")
	}
	if !IsNonReversibleActionType("kill_process") || !IsNonReversibleActionType("systemd_restart") || IsNonReversibleActionType("unknown_custom") {
		t.Fatal("unexpected IsNonReversibleActionType behavior")
	}
	if IsReversibleSnapshot("systemd_action", `{"op":"restart","reversible":false,"non_reversible":true}`) {
		t.Fatal("expected snapshot marked non-reversible to return false")
	}
	if !IsReversibleSnapshot("systemd_action", `{"op":"stop","unit":"nginx.service"}`) {
		t.Fatal("expected normal systemd stop snapshot to be reversible")
	}
	if d, ok := DescriptorFor("firewall_action"); !ok || !d.RequiresDeadman || d.DefaultUndoTTL != DefaultUndoTTL {
		t.Fatalf("unexpected firewall_action descriptor: ok=%v d=%+v", ok, d)
	}
	if len(NonReversibleActionTypes()) == 0 {
		t.Fatal("expected non-empty NonReversibleActionTypes")
	}
}

func TestSaveEvidenceDestinationSymlinkEscapeOExclAndSystemdScrub(t *testing.T) {
	baseTmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	allowedLogs := filepath.Join(baseTmp, "allowed-logs")
	systemdDir := filepath.Join(baseTmp, "etc", "systemd", "system")
	outsideDir := filepath.Join(baseTmp, "outside-etc")
	dataDir := filepath.Join(baseTmp, "data")
	for _, d := range []string{allowedLogs, systemdDir, outsideDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Benign log with secret token + CaptureSocketsFn injection.
	benignPath := filepath.Join(allowedLogs, "app.log")
	if err := os.WriteFile(benignPath, []byte("alert Authorization: Bearer secret_evidence_tok_9876543210\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Systemd unit containing case-insensitive / whitespace / multiline Environment= & EnvironmentFile=.
	unitContent := strings.Join([]string{
		"[Unit]",
		"Description=Demo",
		"[Service]",
		"User=demo",
		"Environment=DB_PASS=inline_super_secret",
		"  environment = \"API_KEY=mixed_case_secret\"",
		"Environment=\"A=1\" \\",
		"  # comment in continuation",
		"  \"B=multiline_secret_value\"",
		"EnvironmentFile = /etc/demo/secrets.env",
		"ExecStart=/usr/bin/demo",
	}, "\n") + "\n"
	unitPath := filepath.Join(systemdDir, "demo.service")
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Outside files and source symlink escapes.
	outsideShadow := filepath.Join(outsideDir, "shadow")
	outsideData := filepath.Join(outsideDir, "rootfile.txt")
	if err := os.WriteFile(outsideShadow, []byte("root:$6$hash:0:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideData, []byte("arbitrary root secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(allowedLogs, "escape")
	if err := os.Symlink(outsideDir, parentLink); err != nil {
		t.Fatal(err)
	}
	leafLink := filepath.Join(allowedLogs, "leaf.log")
	if err := os.Symlink(outsideData, leafLink); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(allowedLogs, ".env")
	if err := os.WriteFile(envFile, []byte("DB_PASS=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	guard := policy.NewGuard(config.DefaultConfig())
	reg := newTestRegistry(Deps{
		NodeID:                  "node-ev",
		DataDir:                 dataDir,
		Guard:                   guard,
		EvidenceAllowedPrefixes: []string{allowedLogs + "/", systemdDir + "/"},
		CaptureSocketsFn: func(pid int) any {
			return []map[string]any{{"proto": "tcp", "pid": pid, "local": "127.0.0.1:8080"}}
		},
	})
	ctx := context.Background()

	// Benign file succeeds with redacted file_sample and injected sockets count.
	okRes := reg.Execute(ctx, core.ToolCall{
		ID:        "ev-ok",
		Name:      "save_evidence",
		Arguments: fmt.Sprintf(`{"incident_id":"inc-1","path":%q}`, benignPath),
	}, true)
	if okRes.IsError {
		t.Fatalf("expected benign evidence save to succeed, got: %s", okRes.Content)
	}
	var out struct {
		EvidenceID string `json:"evidence_id"`
		Path       string `json:"path"`
		Sockets    int    `json:"sockets"`
	}
	if err := json.Unmarshal([]byte(okRes.Content), &out); err != nil || out.Path == "" || out.Sockets != 1 {
		t.Fatalf("unexpected save_evidence payload: %s", okRes.Content)
	}
	fi, err := os.Stat(out.Path)
	if err != nil {
		t.Fatalf("stat saved evidence: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("evidence file mode = %#o, want 0600", fi.Mode().Perm())
	}
	onDisk, err := os.ReadFile(out.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDisk), "secret_evidence_tok_9876543210") {
		t.Fatalf("saved evidence on disk was NOT redacted: %s", string(onDisk))
	}

	// Systemd unit evidence scrubs ALL Environment= / EnvironmentFile= variants on disk.
	unitRes := reg.Execute(ctx, core.ToolCall{
		ID:        "ev-unit",
		Name:      "save_evidence",
		Arguments: fmt.Sprintf(`{"incident_id":"inc-2","path":%q}`, unitPath),
	}, true)
	if unitRes.IsError {
		t.Fatalf("systemd unit save_evidence failed: %s", unitRes.Content)
	}
	var unitOut struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal([]byte(unitRes.Content), &unitOut)
	unitDisk, err := os.ReadFile(unitOut.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"inline_super_secret", "mixed_case_secret", "multiline_secret_value", "/etc/demo/secrets.env"} {
		if strings.Contains(string(unitDisk), secret) {
			t.Fatalf("systemd env secret %q leaked into saved evidence: %s", secret, string(unitDisk))
		}
	}
	if !strings.Contains(string(unitDisk), "Environment=[REDACTED:systemd_env]") ||
		!strings.Contains(string(unitDisk), "EnvironmentFile=[REDACTED:systemd_env_file]") ||
		!strings.Contains(string(unitDisk), "ExecStart=/usr/bin/demo") {
		t.Fatalf("unexpected scrubbed systemd evidence: %s", string(unitDisk))
	}

	// Source parent-dir & leaf symlink escapes and secret paths MUST be rejected.
	for _, escapePath := range []string{
		filepath.Join(parentLink, "shadow"),
		filepath.Join(parentLink, "rootfile.txt"),
		leafLink,
		outsideData,
		envFile,
		"/var/lib/vigil/keys/node.key",
	} {
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "ev-esc",
			Name:      "save_evidence",
			Arguments: fmt.Sprintf(`{"path":%q}`, escapePath),
		}, true)
		if !res.IsError {
			t.Fatalf("save_evidence MUST reject %q, got success: %s", escapePath, res.Content)
		}
	}

	// Destination symlink escape: <dataDir>/evidence -> <outsideDir> MUST be rejected with 0 files written outside!
	symDataDir := filepath.Join(baseTmp, "data-symlink-attack")
	if err := os.MkdirAll(symDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideDest := filepath.Join(baseTmp, "outside-dest")
	if err := os.MkdirAll(outsideDest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDest, filepath.Join(symDataDir, "evidence")); err != nil {
		t.Fatal(err)
	}
	symReg := newTestRegistry(Deps{
		NodeID:                  "node-sym",
		DataDir:                 symDataDir,
		Guard:                   guard,
		EvidenceAllowedPrefixes: []string{allowedLogs + "/"},
	})
	symRes := symReg.Execute(ctx, core.ToolCall{
		ID:        "ev-dest-sym",
		Name:      "save_evidence",
		Arguments: fmt.Sprintf(`{"path":%q}`, benignPath),
	}, true)
	if !symRes.IsError || !strings.Contains(symRes.Content, "symlink") {
		t.Fatalf("expected symlinked destination evidence dir to fail closed, got %+v", symRes)
	}
	entries, err := os.ReadDir(outsideDest)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 files written into symlink target dir, got %d (err=%v)", len(entries), err)
	}

	// Pre-existing regular file at <dataDir>/evidence MUST be rejected.
	fileDataDir := filepath.Join(baseTmp, "data-file-attack")
	if err := os.MkdirAll(fileDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fileDataDir, "evidence"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeSafeEvidenceFile(fileDataDir, "ev-test.json", []byte("{}")); err == nil {
		t.Fatal("expected writeSafeEvidenceFile to reject non-directory evidence path")
	}

	// O_EXCL refuses overwriting an existing file inside evidence/.
	if _, err := writeSafeEvidenceFile(dataDir, "dup.json", []byte("first")); err != nil {
		t.Fatalf("first writeSafeEvidenceFile failed: %v", err)
	}
	if _, err := writeSafeEvidenceFile(dataDir, "dup.json", []byte("second")); err == nil {
		t.Fatal("expected O_EXCL to reject overwriting existing evidence file")
	}
}

func TestSystemdAndDockerRestartNonReversibleSnapshots(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			u := args[len(args)-1]
			return []byte(u + "\n" + u + "\n"), nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return []byte("active\n"), nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-enabled" {
			return []byte("enabled\n"), nil
		}
		if name == "docker" && len(args) > 0 && args[0] == "inspect" {
			return []byte("/web-app|nginx:alpine|abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789|running\n"), nil
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()
	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	guard.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		return "/web-app", "nginx:alpine", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", nil
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Store: st, Guard: guard, Journal: j})

	// 1. systemd_action op=restart -> UndoExpiresAt == nil, CanUndoAction == false, UndoAction rejected.
	syRes := reg.Execute(ctx, core.ToolCall{
		ID:        "sy-restart",
		Name:      "systemd_action",
		Arguments: `{"op":"restart","unit":"nginx.service"}`,
	}, true)
	if syRes.IsError {
		t.Fatalf("systemd_action restart failed: %+v", syRes)
	}
	var syOut struct {
		ActionID     string             `json:"action_id"`
		ActionRecord *core.ActionRecord `json:"action_record"`
	}
	if err := json.Unmarshal([]byte(syRes.Content), &syOut); err != nil || syOut.ActionRecord == nil {
		t.Fatalf("decode systemd_action output: %v (%s)", err, syRes.Content)
	}
	if syOut.ActionRecord.UndoExpiresAt != nil {
		t.Fatalf("expected systemd_action restart UndoExpiresAt=nil, got %v", syOut.ActionRecord.UndoExpiresAt)
	}
	if !core.IsSnapshotMarkedNonReversible(syOut.ActionRecord.SnapshotJSON) {
		t.Fatalf("expected systemd_action restart snapshot marked non-reversible, got %s", syOut.ActionRecord.SnapshotJSON)
	}
	if policy.CanUndoAction(*syOut.ActionRecord, time.Now().UTC()) {
		t.Fatalf("expected policy.CanUndoAction=false for systemd_action restart")
	}
	if IsReversibleSnapshot("systemd_action", syOut.ActionRecord.SnapshotJSON) {
		t.Fatalf("expected IsReversibleSnapshot=false for systemd_action restart")
	}
	if _, err := j.UndoAction(ctx, syOut.ActionID); !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for systemd_action restart, got %v", err)
	}

	// 2. docker_action op=restart -> UndoExpiresAt == nil, CanUndoAction == false, UndoAction rejected.
	dkRes := reg.Execute(ctx, core.ToolCall{
		ID:        "dk-restart",
		Name:      "docker_action",
		Arguments: `{"op":"restart","container":"web-app"}`,
	}, true)
	if dkRes.IsError {
		t.Fatalf("docker_action restart failed: %+v", dkRes)
	}
	var dkOut struct {
		ActionID     string             `json:"action_id"`
		ActionRecord *core.ActionRecord `json:"action_record"`
	}
	if err := json.Unmarshal([]byte(dkRes.Content), &dkOut); err != nil || dkOut.ActionRecord == nil {
		t.Fatalf("decode docker_action output: %v (%s)", err, dkRes.Content)
	}
	if dkOut.ActionRecord.UndoExpiresAt != nil {
		t.Fatalf("expected docker_action restart UndoExpiresAt=nil, got %v", dkOut.ActionRecord.UndoExpiresAt)
	}
	if !core.IsSnapshotMarkedNonReversible(dkOut.ActionRecord.SnapshotJSON) {
		t.Fatalf("expected docker_action restart snapshot marked non-reversible, got %s", dkOut.ActionRecord.SnapshotJSON)
	}
	if policy.CanUndoAction(*dkOut.ActionRecord, time.Now().UTC()) {
		t.Fatalf("expected policy.CanUndoAction=false for docker_action restart")
	}
	if IsReversibleSnapshot("docker_action", dkOut.ActionRecord.SnapshotJSON) {
		t.Fatalf("expected IsReversibleSnapshot=false for docker_action restart")
	}
	if _, err := j.UndoAction(ctx, dkOut.ActionID); !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for docker_action restart, got %v", err)
	}
}

func TestForgedSnapshotsRejectedByPolicyGuardInAllReverters(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origKill := killFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		killFn = origKill
	})

	const sshdPID = 44001
	procRoot := makeSyntheticProcRoot(t, map[int]struct {
		comm string
		exe  string
		uid  int
	}{
		sshdPID: {comm: "sshd", exe: "/usr/sbin/sshd", uid: 0},
	})

	var mutatingCmds []string
	var sentSignals []string
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			u := args[len(args)-1]
			if u == "sneaky-alias.service" {
				return []byte("sshd.service\nsshd.service sneaky-alias.service\n"), nil
			}
			return []byte(u + "\n" + u + "\n"), nil
		}
		if name == "docker" && len(args) > 0 && args[0] == "inspect" {
			tgt := args[len(args)-1]
			if tgt == "deadbeef1234" {
				return []byte("/vigil-postgres|postgres:16|deadbeef1234|exited\n"), nil
			}
			return []byte("/" + tgt + "|nginx:alpine|" + tgt + "|exited\n"), nil
		}
		mutatingCmds = append(mutatingCmds, line)
		return []byte("ok"), nil
	}
	killFn = func(pid int, sig syscall.Signal) error {
		sentSignals = append(sentSignals, fmt.Sprintf("%d:%s", pid, sig.String()))
		return nil
	}

	tmp := t.TempDir()
	cfg := config.DefaultConfig()
	guard := policy.NewGuard(cfg)
	guard.SetProcRoot(procRoot)
	guard.AddProtectedInfraIPs("198.51.100.77")
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		if unit == "sneaky-alias.service" {
			return "sshd.service", []string{"sshd.service", "sneaky-alias.service"}, nil
		}
		return unit, []string{unit}, nil
	})
	guard.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		if target == "deadbeef1234" {
			return "/vigil-postgres", "postgres:16", "deadbeef1234", nil
		}
		return "/" + target, "nginx:alpine", target, nil
	})

	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	RegisterDefaultReverters(j, guard)

	writeForged := func(actionType, target string, snap map[string]any) string {
		rec, err := j.RecordAndArm(ctx, "inc-forged", "n1", actionType, target, map[string]any{}, snap, false)
		if err != nil {
			t.Fatalf("RecordAndArm(%s): %v", actionType, err)
		}
		return rec.ID
	}

	cases := []struct {
		name       string
		actionType string
		target     string
		snap       map[string]any
	}{
		// firewall_action forged snapshots
		{"fw_unblock_reblocks_loopback", "firewall_action", "127.0.0.1", map[string]any{"op": "unblock_ip", "ip": "127.0.0.1", "backend": "ufw", "had_block": true}},
		{"fw_unblock_reblocks_hub_infra_ip", "firewall_action", "198.51.100.77", map[string]any{"op": "unblock_ip", "ip": "198.51.100.77", "backend": "ufw", "had_block": true}},
		{"fw_block_loopback", "firewall_action", "127.0.0.1", map[string]any{"op": "block_ip", "ip": "127.0.0.1", "backend": "ufw"}},
		{"fw_close_protected_ssh_port", "firewall_action", "22", map[string]any{"op": "close_port", "port": 22, "proto": "tcp", "backend": "ufw"}},
		// systemd_action forged snapshots
		{"systemd_start_reverts_by_stopping_sshd", "systemd_action", "sshd.service", map[string]any{"op": "start", "unit": "sshd.service", "prev_state": "inactive"}},
		{"systemd_enable_reverts_by_disabling_vigil", "systemd_action", "vigil.service", map[string]any{"op": "enable", "unit": "vigil.service", "prev_enabled": "disabled"}},
		{"systemd_stop_dangerous_poweroff", "systemd_action", "systemd-poweroff.service", map[string]any{"op": "stop", "unit": "systemd-poweroff.service", "prev_state": "active"}},
		{"systemd_alias_resolving_to_sshd", "systemd_action", "sneaky-alias.service", map[string]any{"op": "start", "unit": "sneaky-alias.service", "prev_state": "inactive"}},
		// docker_action forged snapshots
		{"docker_start_reverts_by_stopping_vigil_postgres", "docker_action", "vigil-postgres", map[string]any{"op": "start", "container": "vigil-postgres", "prev_state": "exited"}},
		{"docker_stop_protected_vigil", "docker_action", "vigil", map[string]any{"op": "stop", "container": "vigil", "prev_state": "running"}},
		{"docker_hex_id_resolving_to_vigil_postgres", "docker_action", "deadbeef1234", map[string]any{"op": "start", "container": "deadbeef1234", "prev_state": "exited"}},
		// freeze_process forged snapshots
		{"freeze_pid_1", "freeze_process", "1", map[string]any{"pid": 1, "op": "freeze", "starttime": 1}},
		{"freeze_protected_sshd_pid", "freeze_process", fmt.Sprintf("%d", sshdPID), map[string]any{"pid": sshdPID, "op": "freeze", "name": "sshd", "starttime": 100000 + sshdPID}},
		{"freeze_missing_starttime", "freeze_process", "44999", map[string]any{"pid": 44999, "op": "freeze", "starttime": 0}},
		// crowdsec_ban forged snapshots
		{"crowdsec_loopback", "crowdsec_ban", "127.0.0.1", map[string]any{"ip": "127.0.0.1"}},
		{"crowdsec_protected_infra_ip", "crowdsec_ban", "198.51.100.77", map[string]any{"ip": "198.51.100.77"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutatingCmds = nil
			sentSignals = nil
			id := writeForged(tc.actionType, tc.target, tc.snap)
			_, err := j.UndoAction(ctx, id)
			if !errors.Is(err, policy.ErrActionNotUndoable) {
				t.Fatalf("forged %s snapshot must be rejected with ErrActionNotUndoable, got err=%v", tc.name, err)
			}
			if len(mutatingCmds) != 0 {
				t.Fatalf("forged %s snapshot executed mutating commands: %v", tc.name, mutatingCmds)
			}
			if len(sentSignals) != 0 {
				t.Fatalf("forged %s snapshot sent signals: %v", tc.name, sentSignals)
			}
		})
	}
}

func TestConfirmActionToolStrictLowercaseAndDisarmsDeadman(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})
	lookPathFn = func(file string) (string, error) {
		if file == "ufw" {
			return "/usr/sbin/ufw", nil
		}
		return "", os.ErrNotExist
	}
	var revertCount atomic.Int32
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ufw" && len(args) > 0 && args[0] == "status" {
			return []byte("Status: active\n"), nil
		}
		if name == "ufw" && len(args) > 0 && args[0] == "delete" {
			revertCount.Add(1)
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 1)
	j.SetUseSystemdRun(false)
	j.SetDeadmanDuration(120 * time.Millisecond)
	defer j.Close()

	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	// Uppercase key rejected strictly.
	if bad := reg.Execute(ctx, core.ToolCall{ID: "c-bad", Name: "confirm_action", Arguments: `{"ACTION_ID":"act-1"}`}, true); !bad.IsError {
		t.Fatalf("expected uppercase ACTION_ID rejected, got %+v", bad)
	}
	// Missing action_id rejected.
	if empty := reg.Execute(ctx, core.ToolCall{ID: "c-empty", Name: "confirm_action", Arguments: `{}`}, true); !empty.IsError {
		t.Fatalf("expected empty confirm_action rejected, got %+v", empty)
	}

	// Apply firewall_action (arms Dead-Man) then confirm via confirm_action tool.
	fwRes := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-dm",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.91"}`,
	}, true)
	if fwRes.IsError {
		t.Fatalf("firewall_action failed: %+v", fwRes)
	}
	var fwOut struct {
		ActionID string `json:"action_id"`
	}
	if err := json.Unmarshal([]byte(fwRes.Content), &fwOut); err != nil || fwOut.ActionID == "" {
		t.Fatalf("missing action_id: %s", fwRes.Content)
	}
	cRes := reg.Execute(ctx, core.ToolCall{
		ID:        "c-ok",
		Name:      "confirm_action",
		Arguments: fmt.Sprintf(`{"action_id":%q}`, fwOut.ActionID),
	}, true)
	if cRes.IsError || !strings.Contains(cRes.Content, `"confirmed"`) {
		t.Fatalf("confirm_action failed: %+v", cRes)
	}
	time.Sleep(220 * time.Millisecond)
	if revertCount.Load() != 0 {
		t.Fatalf("confirmed action auto-reverted unexpectedly (%d)", revertCount.Load())
	}
}

func TestRunCmdExecsafeEnforcement(t *testing.T) {
	ctx := context.Background()
	for _, sh := range []string{"sh", "bash", "/bin/sh"} {
		if _, err := RunCmd(ctx, sh, "-c", "id"); !errors.Is(err, execsafe.ErrShellDisallowed) {
			t.Fatalf("RunCmd(%q) err = %v, want ErrShellDisallowed", sh, err)
		}
	}
	for _, unlisted := range []string{"curl", "python3", "true"} {
		if _, err := RunCmd(ctx, unlisted); !errors.Is(err, execsafe.ErrBinaryNotAllowed) {
			t.Fatalf("RunCmd(%q) err = %v, want ErrBinaryNotAllowed", unlisted, err)
		}
	}
	if _, err := RunCmd(ctx, "systemctl", "bad\x00arg"); !errors.Is(err, execsafe.ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for NUL arg, got %v", err)
	}
	for _, bin := range []string{"ufw", "nft", "iptables", "ip6tables", "cscli", "systemctl", "docker", "journalctl", "apt-get", "dnf", "yum", "apk", "dpkg-query", "rpm"} {
		if !slices.Contains(actionsCmdAllowlist, bin) {
			t.Fatalf("actionsCmdAllowlist missing required binary %q", bin)
		}
	}
}

func TestIsDeniedEvidenceSecretPath(t *testing.T) {
	for _, denied := range []string{
		"/etc/shadow",
		"/etc/vigil/config.yaml",
		"/proc/1/environ",
		"/tmp/.env",
		"/tmp/prod.env",
		"/etc/nginx/htpasswd",
		"/var/log/tls.key",
		"/tmp/id_ed25519",
		"/var/lib/vigil",
		"/var/lib/vigil/keys/node.key",
		"/var/lib/vigil/ephemeral_web_token",
		"/var/lib/vigil/vigil.db",
		"/var/lib/vigil/../vigil/vigil.env",
		"/var/lib/vigil-agent/keys/node.key",
		"/var/lib/vigil-execd/snapshots/act-1.json",
		"/var/lib/vigil-hub/ephemeral_web_token",
	} {
		if !IsDeniedEvidenceSecretPath(denied) {
			t.Fatalf("expected IsDeniedEvidenceSecretPath(%q) = true", denied)
		}
	}
	for _, allowed := range []string{
		"/var/log/nginx/access.log",
		"/tmp/id_ed25519.pub",
		"/var/lib/vigil_other/log.txt",
	} {
		if IsDeniedEvidenceSecretPath(allowed) {
			t.Fatalf("expected IsDeniedEvidenceSecretPath(%q) = false", allowed)
		}
	}
}

func TestFirewallBackendsUFWNftablesIP6TablesAndDockerUser(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	type cmdCall struct {
		name string
		args string
	}
	var calls []cmdCall
	avail := map[string]bool{}
	hasDockerUser := true
	ufwStatusOut := "Status: active\n"
	nftChainOut := ""
	iptRules := map[string]bool{}
	nftElems := map[string]bool{}

	lookPathFn = func(file string) (string, error) {
		if avail[file] {
			return "/usr/sbin/" + file, nil
		}
		return "", fmt.Errorf("not found: %s", file)
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, cmdCall{name: name, args: joined})
		if name == "ufw" && joined == "status" {
			return []byte(ufwStatusOut), nil
		}
		if name == "iptables" || name == "ip6tables" {
			eff := stripIPTablesWaitArgs(t, name, args)
			effJoined := strings.Join(eff, " ")
			if effJoined == "-L DOCKER-USER -n" {
				if !hasDockerUser {
					return nil, fmt.Errorf("iptables: No chain/target/match by that name")
				}
				return []byte("Chain DOCKER-USER"), nil
			}
			if len(eff) >= 2 {
				ruleKey := name + ":" + strings.Join(eff[1:], " ")
				if eff[0] == "-I" && len(eff) >= 3 && eff[1] == "DOCKER-USER" && eff[2] == "1" {
					ruleKey = name + ":DOCKER-USER " + strings.Join(eff[3:], " ")
				}
				switch eff[0] {
				case "-C":
					if iptRules[ruleKey] {
						return []byte(""), nil
					}
					return nil, fmt.Errorf("iptables: Bad rule (does a matching rule exist in that chain?)")
				case "-I":
					iptRules[ruleKey] = true
					return []byte("ok"), nil
				case "-D":
					if !iptRules[ruleKey] {
						return nil, fmt.Errorf("iptables: Bad rule")
					}
					delete(iptRules, ruleKey)
					return []byte("ok"), nil
				}
			}
		}
		if name == "nft" {
			if strings.HasPrefix(joined, "list chain inet vigil ") {
				return []byte(nftChainOut), nil
			}
			if len(args) >= 6 && args[1] == "element" {
				elemKey := args[4] + ":" + args[5]
				switch args[0] {
				case "get":
					if nftElems[elemKey] {
						return []byte("ok"), nil
					}
					return nil, fmt.Errorf("nft: element not found")
				case "add":
					nftElems[elemKey] = true
					return []byte("ok"), nil
				case "delete":
					delete(nftElems, elemKey)
					return []byte("ok"), nil
				}
			}
		}
		return []byte("ok"), nil
	}

	hasCall := func(name, substr string) bool {
		for _, c := range calls {
			if c.name == name && strings.Contains(c.args, substr) {
				return true
			}
		}
		return false
	}

	avail = map[string]bool{"ufw": true, "nft": true, "iptables": true, "ip6tables": true}
	ufwStatusOut = "Status: active\n"
	calls = nil
	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	reg := newTestRegistry(Deps{NodeID: "edge-1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	res := reg.Execute(ctx, core.ToolCall{
		ID:        "fw1",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.50","incident_id":"inc-1"}`,
	}, true)
	if res.IsError {
		t.Fatalf("ufw block_ip failed: %+v", res)
	}
	if !hasCall("ufw", "status") || !hasCall("ufw", "insert 1 deny from 203.0.113.50 to any") ||
		!hasCall("iptables", "-C DOCKER-USER -s 203.0.113.50 -j DROP") ||
		!hasCall("iptables", "-I DOCKER-USER 1 -s 203.0.113.50 -j DROP") {
		t.Fatalf("expected ufw status + insert 1 + DOCKER-USER -C/-I calls, got %+v", calls)
	}
	var outMap struct {
		ActionID     string             `json:"action_id"`
		ActionRecord *core.ActionRecord `json:"action_record"`
	}
	if err := json.Unmarshal([]byte(res.Content), &outMap); err != nil {
		t.Fatalf("unmarshal firewall_action output: %v", err)
	}
	actID := outMap.ActionID
	if actID == "" || outMap.ActionRecord == nil || outMap.ActionRecord.ID != actID || outMap.ActionRecord.Target != "203.0.113.50" {
		t.Fatalf("expected action_id + action_record in firewall_action result, got %+v", outMap)
	}
	calls = nil
	if _, err := j.UndoAction(ctx, actID); err != nil {
		t.Fatalf("undo ufw block_ip: %v", err)
	}
	if !hasCall("ufw", "delete deny from 203.0.113.50 to any") || !hasCall("iptables", "-D DOCKER-USER -s 203.0.113.50 -j DROP") {
		t.Fatalf("expected ufw unblock + DOCKER-USER delete on undo, got %+v", calls)
	}

	calls = nil
	if _, err := applyFirewall(ctx, "close_port", "", 8081); err != nil {
		t.Fatalf("ufw close_port: %v", err)
	}
	if !hasCall("ufw", "insert 1 deny 8081") {
		t.Fatalf("expected ufw insert 1 deny 8081, got %+v", calls)
	}

	ufwStatusOut = "Status: inactive\n"
	calls = nil
	if _, err := applyFirewall(ctx, "block_ip", "203.0.113.51", 0); err != nil {
		t.Fatalf("inactive ufw fallthrough to nft: %v", err)
	}
	if hasCall("ufw", "deny") {
		t.Fatalf("inactive ufw must not be used for deny rules, got %+v", calls)
	}
	if !hasCall("nft", "add element inet vigil blocked_v4 { 203.0.113.51 }") {
		t.Fatalf("expected inactive ufw to fall through to nftables, got %+v", calls)
	}

	avail = map[string]bool{"nft": true, "iptables": true, "ip6tables": true}
	calls = nil
	nftChainOut = ""
	resV6 := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-nft-v6",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"2001:db8::42"}`,
	}, true)
	if resV6.IsError {
		t.Fatalf("nft block_ip IPv6 failed: %+v", resV6)
	}
	if !hasCall("nft", "add table inet vigil") ||
		!hasCall("nft", "add set inet vigil blocked_v6 { type ipv6_addr; }") ||
		!hasCall("nft", "add element inet vigil blocked_v6 { 2001:db8::42 }") ||
		!hasCall("ip6tables", "-I DOCKER-USER 1 -s 2001:db8::42 -j DROP") {
		t.Fatalf("unexpected nft IPv6 calls: %+v", calls)
	}

	calls = nil
	resPort := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-nft-port",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":8080}`,
	}, true)
	if resPort.IsError {
		t.Fatalf("nft close_port failed: %+v", resPort)
	}
	if !hasCall("nft", `add rule inet vigil input iifname != "lo" tcp dport @blocked_ports drop`) ||
		!hasCall("nft", `add rule inet vigil vigil_forward ct status dnat tcp dport @blocked_ports drop`) ||
		!hasCall("nft", "add element inet vigil blocked_ports { 8080 }") {
		t.Fatalf("expected nft lo-exempt input + dnat vigil_forward + blocked_ports add, got %+v", calls)
	}
	outMap.ActionID = ""
	outMap.ActionRecord = nil
	_ = json.Unmarshal([]byte(resPort.Content), &outMap)
	portActID := outMap.ActionID
	calls = nil
	if _, err := j.UndoAction(ctx, portActID); err != nil {
		t.Fatalf("undo nft close_port: %v", err)
	}
	if !hasCall("nft", "delete element inet vigil blocked_ports { 8080 }") {
		t.Fatalf("expected nft blocked_ports delete on undo, got %+v", calls)
	}

	avail = map[string]bool{"iptables": true, "ip6tables": true}
	calls = nil
	if _, err := applyFirewall(ctx, "block_ip", "2001:db8::99", 0); err != nil {
		t.Fatalf("ip6tables block_ip: %v", err)
	}
	if !hasCall("ip6tables", "-I INPUT -s 2001:db8::99 -j DROP") || !hasCall("ip6tables", "-I DOCKER-USER 1 -s 2001:db8::99 -j DROP") {
		t.Fatalf("expected ip6tables INPUT + DOCKER-USER, got %+v", calls)
	}
	calls = nil
	if _, err := applyFirewall(ctx, "close_port", "", 9000); err != nil {
		t.Fatalf("iptables+ip6tables close_port: %v", err)
	}
	if !hasCall("iptables", "-I INPUT ! -i lo -p tcp --dport 9000 -j DROP") ||
		!hasCall("ip6tables", "-I INPUT ! -i lo -p tcp --dport 9000 -j DROP") ||
		!hasCall("iptables", "-I DOCKER-USER 1 -m conntrack --ctstate DNAT -p tcp --dport 9000 -j DROP") {
		t.Fatalf("expected lo-exempt INPUT + DNAT DOCKER-USER close_port on iptables and ip6tables, got %+v", calls)
	}
	calls = nil
	if _, err := applyFirewall(ctx, "open_port", "", 9000); err != nil {
		t.Fatalf("iptables+ip6tables open_port: %v", err)
	}
	if !hasCall("iptables", "-D INPUT ! -i lo -p tcp --dport 9000 -j DROP") ||
		!hasCall("ip6tables", "-D INPUT ! -i lo -p tcp --dport 9000 -j DROP") ||
		!hasCall("iptables", "-D DOCKER-USER -m conntrack --ctstate DNAT -p tcp --dport 9000 -j DROP") {
		t.Fatalf("expected lo-exempt INPUT + DNAT DOCKER-USER open_port on iptables and ip6tables, got %+v", calls)
	}

	avail = map[string]bool{}
	resFail := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-none",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.77"}`,
	}, true)
	if !resFail.IsError || !strings.Contains(resFail.Content, "no supported firewall CLI") {
		t.Fatalf("expected no supported firewall CLI error, got %+v", resFail)
	}
}

func TestKillProcessCrowdSecSystemdDockerAndFreezeAuditing(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origKill := killFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		killFn = origKill
	})

	const (
		minerPID = 41001
		roguePID = 41002
	)
	procRoot := makeSyntheticProcRoot(t, map[int]struct {
		comm string
		exe  string
		uid  int
	}{
		minerPID: {comm: "miner", exe: "/tmp/miner", uid: 1000},
		roguePID: {comm: "rogue", exe: "/tmp/rogue", uid: 1000},
	})

	var signals []string
	var cmds []string
	killFn = func(pid int, sig syscall.Signal) error {
		signals = append(signals, fmt.Sprintf("%d:%s", pid, sig.String()))
		return nil
	}
	lookPathFn = func(file string) (string, error) {
		return "/usr/bin/" + file, nil
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			u := args[len(args)-1]
			return []byte(u + "\n" + u + "\n"), nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return []byte("active\n"), nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-enabled" {
			return []byte("enabled\n"), nil
		}
		if name == "cscli" && len(args) >= 2 && args[0] == "decisions" && args[1] == "list" {
			return []byte("null\n"), nil
		}
		if name == "docker" && len(args) > 0 && args[0] == "inspect" {
			return []byte("/app-worker|myapp:latest|11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff|running\n"), nil
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()
	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetProcRoot(procRoot)
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	guard.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		return "/app-worker", "myapp:latest", "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", nil
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Store: st, Guard: guard, Journal: j})

	hasCmd := func(want string) bool { return slices.Contains(cmds, want) }
	hasSignal := func(want string) bool { return slices.Contains(signals, want) }

	killRes := reg.Execute(ctx, core.ToolCall{
		ID:        "k1",
		Name:      "kill_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"force":true,"name":"miner","incident_id":"inc-kill"}`, minerPID),
	}, true)
	if killRes.IsError {
		t.Fatalf("kill_process failed: %+v", killRes)
	}
	if !hasSignal(fmt.Sprintf("%d:%s", minerPID, syscall.SIGKILL.String())) {
		t.Fatalf("expected SIGKILL signal recorded for pid %d, got signals=%v", minerPID, signals)
	}
	var killOut map[string]any
	_ = json.Unmarshal([]byte(killRes.Content), &killOut)
	killActID, _ := killOut["action_id"].(string)
	if killActID == "" {
		t.Fatalf("expected non-empty action_id from kill_process, got %+v", killOut)
	}
	killRec, err := st.GetAction(ctx, killActID)
	if err != nil || killRec.ActionType != "kill_process" || killRec.Target != fmt.Sprintf("%d", minerPID) {
		t.Fatalf("expected persisted kill_process action record, got rec=%+v err=%v", killRec, err)
	}

	csRes := reg.Execute(ctx, core.ToolCall{
		ID:        "cs1",
		Name:      "crowdsec_ban",
		Arguments: `{"ip":"203.0.113.88","duration":"2h","reason":"bruteforce","incident_id":"inc-cs"}`,
	}, true)
	if csRes.IsError {
		t.Fatalf("crowdsec_ban failed: %+v", csRes)
	}
	var csOut map[string]any
	_ = json.Unmarshal([]byte(csRes.Content), &csOut)
	csActID, _ := csOut["action_id"].(string)
	if csActID == "" || csOut["deadman_armed"] != true {
		t.Fatalf("expected action_id and deadman_armed=true from crowdsec_ban, got %+v", csOut)
	}
	if !hasCmd("cscli decisions add --ip 203.0.113.88 --duration 2h --reason bruteforce") {
		t.Fatalf("expected cscli decisions add in cmds=%v", cmds)
	}
	if _, err := j.UndoAction(ctx, csActID); err != nil {
		t.Fatalf("undo crowdsec_ban: %v", err)
	}
	if !hasCmd("cscli decisions delete --ip 203.0.113.88") {
		t.Fatalf("expected cscli decisions delete on undo, got cmds=%v", cmds)
	}

	frRes := reg.Execute(ctx, core.ToolCall{
		ID:        "fr1",
		Name:      "freeze_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"op":"freeze","name":"rogue"}`, roguePID),
	}, true)
	if frRes.IsError {
		t.Fatalf("freeze_process failed: %+v", frRes)
	}
	if !hasSignal(fmt.Sprintf("%d:%s", roguePID, syscall.SIGSTOP.String())) {
		t.Fatalf("expected SIGSTOP signal for pid %d, got signals=%v", roguePID, signals)
	}
	var frOut map[string]any
	_ = json.Unmarshal([]byte(frRes.Content), &frOut)
	if _, err := j.UndoAction(ctx, frOut["action_id"].(string)); err != nil {
		t.Fatalf("undo freeze_process: %v", err)
	}
	if !hasSignal(fmt.Sprintf("%d:%s", roguePID, syscall.SIGCONT.String())) {
		t.Fatalf("expected SIGCONT signal on undo for pid %d, got signals=%v", roguePID, signals)
	}

	syRes := reg.Execute(ctx, core.ToolCall{
		ID:        "sy1",
		Name:      "systemd_action",
		Arguments: `{"op":"stop","unit":"nginx.service"}`,
	}, true)
	if syRes.IsError {
		t.Fatalf("systemd_action stop failed: %+v", syRes)
	}
	if !hasCmd("systemctl stop nginx.service") {
		t.Fatalf("expected systemctl stop nginx.service in cmds=%v", cmds)
	}
	var syOut map[string]any
	_ = json.Unmarshal([]byte(syRes.Content), &syOut)
	if _, err := j.UndoAction(ctx, syOut["action_id"].(string)); err != nil {
		t.Fatalf("undo systemd_action: %v", err)
	}
	if !hasCmd("systemctl start nginx.service") {
		t.Fatalf("expected systemctl start nginx.service on undo in cmds=%v", cmds)
	}

	dkRes := reg.Execute(ctx, core.ToolCall{
		ID:        "dk1",
		Name:      "docker_action",
		Arguments: `{"op":"pause","container":"app-worker"}`,
	}, true)
	if dkRes.IsError {
		t.Fatalf("docker_action pause failed: %+v", dkRes)
	}
	if !hasCmd("docker pause app-worker") {
		t.Fatalf("expected docker pause app-worker in cmds=%v", cmds)
	}
	var dkOut map[string]any
	_ = json.Unmarshal([]byte(dkRes.Content), &dkOut)
	if _, err := j.UndoAction(ctx, dkOut["action_id"].(string)); err != nil {
		t.Fatalf("undo docker_action: %v", err)
	}
	if !hasCmd("docker unpause app-worker") {
		t.Fatalf("expected docker unpause app-worker on undo in cmds=%v", cmds)
	}
}

func TestSaveEvidenceForensicAllowlistAndDenylist(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Store: st, Guard: policy.NewGuard(config.DefaultConfig())})

	symOutside := filepath.Join(tmp, "escape.log")
	if err := os.Symlink("/etc/passwd", symOutside); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(tmp, ".env")
	_ = os.WriteFile(envFile, []byte("DB_PASS=secret12345"), 0o600)
	pgPass := filepath.Join(tmp, ".pgpass")
	_ = os.WriteFile(pgPass, []byte("localhost:5432:*:vigil:secret"), 0o600)

	for _, denied := range []string{
		"/etc/passwd",
		"/etc/hosts",
		"/proc/version",
		"relative/file.log",
		symOutside,
		envFile,
		pgPass,
	} {
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "ev-deny",
			Name:      "save_evidence",
			Arguments: fmt.Sprintf(`{"incident_id":"inc-1","path":%q}`, denied),
		}, true)
		if !res.IsError {
			t.Fatalf("expected save_evidence(%q) denied, got ok: %+v", denied, res)
		}
	}

	for _, allowed := range []string{
		"/var/log/syslog",
		"/etc/nginx/nginx.conf",
		"/etc/caddy/Caddyfile",
		"/etc/systemd/system/app.service",
		"/etc/cron.d/backup",
		"/etc/cron.daily/logrotate",
		"/etc/cron.hourly/check",
		"/tmp/forensic.txt",
		"/dev/shm/dropper.bin",
	} {
		if !isAllowedEvidencePath(allowed) {
			t.Fatalf("expected %q to be in forensic allowlist", allowed)
		}
	}
}

func TestActionToolsFailClosedOnJournalErrorAndReturnActionRecord(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origKill := killFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		killFn = origKill
	})

	const targetPID = 42001
	procRoot := makeSyntheticProcRoot(t, map[int]struct {
		comm string
		exe  string
		uid  int
	}{
		targetPID: {comm: "miner", exe: "/tmp/miner", uid: 1000},
	})

	mutatingCalls := 0
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			u := args[len(args)-1]
			return []byte(u + "\n" + u + "\n"), nil
		}
		if name == "systemctl" && (joined == "is-active nginx.service" || joined == "is-enabled nginx.service") {
			return []byte("active\n"), nil
		}
		if name == "cscli" && len(args) >= 2 && args[0] == "decisions" && args[1] == "list" {
			return []byte("null\n"), nil
		}
		if name == "ufw" && joined == "status" {
			return []byte("Status: active\n"), nil
		}
		if name == "docker" && len(args) > 0 && args[0] == "inspect" {
			return []byte("/app-worker|myapp:latest|11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff|running\n"), nil
		}
		if name == "iptables" || name == "ip6tables" {
			eff := stripIPTablesWaitArgs(t, name, args)
			if len(eff) > 0 && (eff[0] == "-L" || eff[0] == "-C") {
				if eff[0] == "-L" {
					return []byte("Chain DOCKER-USER"), nil
				}
				return nil, fmt.Errorf("rule not present")
			}
		}
		mutatingCalls++
		return []byte("ok"), nil
	}
	killFn = func(_ int, _ syscall.Signal) error {
		mutatingCalls++
		return nil
	}

	makeGuard := func() *policy.Guard {
		g := policy.NewGuard(config.DefaultConfig())
		g.SetProcRoot(procRoot)
		g.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
			return unit, []string{unit}, nil
		})
		g.SetDockerInspectFunc(func(_ context.Context, _ string) (string, string, string, error) {
			return "/app-worker", "myapp:latest", "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", nil
		})
		return g
	}

	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "snapshots"), []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	badJournal := policy.NewJournal(badDir, nil, 5)
	badJournal.SetUseSystemdRun(false)
	defer badJournal.Close()

	badReg := newTestRegistry(Deps{
		NodeID:  "edge-fail",
		DataDir: badDir,
		Guard:   makeGuard(),
		Journal: badJournal,
	})

	cases := []struct {
		name string
		args string
	}{
		{"systemd_action", `{"op":"restart","unit":"nginx.service","incident_id":"inc-1"}`},
		{"docker_action", `{"op":"restart","container":"app-worker","incident_id":"inc-1"}`},
		{"firewall_action", `{"op":"block_ip","ip":"203.0.113.77","incident_id":"inc-1"}`},
		{"freeze_process", fmt.Sprintf(`{"pid":%d,"op":"freeze","name":"miner","incident_id":"inc-1"}`, targetPID)},
		{"kill_process", fmt.Sprintf(`{"pid":%d,"force":true,"name":"miner","incident_id":"inc-1"}`, targetPID)},
		{"crowdsec_ban", `{"ip":"203.0.113.77","duration":"1h","incident_id":"inc-1"}`},
	}

	for _, tc := range cases {
		res := badReg.Execute(ctx, core.ToolCall{ID: "fail-" + tc.name, Name: tc.name, Arguments: tc.args}, true)
		if !res.IsError || !strings.Contains(res.Content, "record action journal") {
			t.Fatalf("%s: expected fail-closed journal error, got %+v", tc.name, res)
		}
	}
	if mutatingCalls != 0 {
		t.Fatalf("expected 0 mutating commands/signals when journal RecordAndArm fails, got %d", mutatingCalls)
	}

	okDir := t.TempDir()
	okJournal := policy.NewJournal(okDir, nil, 5)
	okJournal.SetUseSystemdRun(false)
	defer okJournal.Close()
	okReg := newTestRegistry(Deps{
		NodeID:  "edge-ok",
		DataDir: okDir,
		Guard:   makeGuard(),
		Journal: okJournal,
	})
	for _, tc := range cases {
		res := okReg.Execute(ctx, core.ToolCall{ID: "ok-" + tc.name, Name: tc.name, Arguments: tc.args}, true)
		if res.IsError {
			t.Fatalf("%s failed unexpectedly: %+v", tc.name, res)
		}
		var body struct {
			ActionID     string             `json:"action_id"`
			ActionRecord *core.ActionRecord `json:"action_record"`
		}
		if err := json.Unmarshal([]byte(res.Content), &body); err != nil {
			t.Fatalf("%s unmarshal failed: %v (%s)", tc.name, err, res.Content)
		}
		if body.ActionID == "" || body.ActionRecord == nil || body.ActionRecord.ID != body.ActionID {
			t.Fatalf("%s missing action_record in output: %+v", tc.name, body)
		}
	}
}

func TestSaveEvidenceVaultFileAndByteQuotas(t *testing.T) {
	ctx := context.Background()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sample := filepath.Join(tmp, "sample.log")
	if err := os.WriteFile(sample, []byte("suspicious log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. File count quota (maxFiles = 2): 3rd call must be rejected cleanly.
	dataDirFiles := t.TempDir()
	regFiles := newTestRegistry(Deps{
		NodeID:                  "n1",
		DataDir:                 dataDirFiles,
		Guard:                   policy.NewGuard(config.DefaultConfig()),
		EvidenceAllowedPrefixes: []string{tmp + "/"},
		MaxEvidenceFiles:        2,
	})
	for i := 0; i < 2; i++ {
		res := regFiles.Execute(ctx, core.ToolCall{
			ID:        fmt.Sprintf("ev-f-%d", i),
			Name:      "save_evidence",
			Arguments: fmt.Sprintf(`{"incident_id":"inc-q","path":%q}`, sample),
		}, true)
		if res.IsError {
			t.Fatalf("save_evidence #%d failed unexpectedly: %+v", i+1, res)
		}
	}
	overFiles := regFiles.Execute(ctx, core.ToolCall{
		ID:        "ev-f-over",
		Name:      "save_evidence",
		Arguments: fmt.Sprintf(`{"incident_id":"inc-q","path":%q}`, sample),
	}, true)
	if !overFiles.IsError || !strings.Contains(overFiles.Content, "file quota exceeded") {
		t.Fatalf("expected file quota error, got %+v", overFiles)
	}

	// 2. Byte quota (maxTotalBytes = 400): 1st bundle (~200B) fits, 2nd exceeds cap.
	dataDirBytes := t.TempDir()
	regBytes := newTestRegistry(Deps{
		NodeID:                  "n1",
		DataDir:                 dataDirBytes,
		Guard:                   policy.NewGuard(config.DefaultConfig()),
		EvidenceAllowedPrefixes: []string{tmp + "/"},
		MaxEvidenceFiles:        10,
		MaxEvidenceTotalBytes:   400,
	})
	first := regBytes.Execute(ctx, core.ToolCall{
		ID:        "ev-b-1",
		Name:      "save_evidence",
		Arguments: fmt.Sprintf(`{"incident_id":"inc-b","path":%q}`, sample),
	}, true)
	if first.IsError {
		t.Fatalf("first save_evidence failed: %+v", first)
	}
	overBytes := regBytes.Execute(ctx, core.ToolCall{
		ID:        "ev-b-over",
		Name:      "save_evidence",
		Arguments: fmt.Sprintf(`{"incident_id":"inc-b","path":%q}`, sample),
	}, true)
	if !overBytes.IsError || !strings.Contains(overBytes.Content, "byte quota exceeded") {
		t.Fatalf("expected byte quota error, got %+v", overBytes)
	}
	if _, err := writeSafeEvidenceFile(dataDirBytes, "too-big.json", make([]byte, defaultMaxSingleEvidenceSize+1)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected single evidence file size cap error, got %v", err)
	}
}

func TestFreezeProcessResumeEnforcesCanAutoFreeze(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origKill := killFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		killFn = origKill
	})

	const sshdPID = 44101
	const minerPID = 44102
	procRoot := makeSyntheticProcRoot(t, map[int]struct {
		comm string
		exe  string
		uid  int
	}{
		sshdPID:  {comm: "sshd", exe: "/usr/sbin/sshd", uid: 0},
		minerPID: {comm: "miner", exe: "/tmp/miner", uid: 1000},
	})

	var signals []string
	killFn = func(pid int, sig syscall.Signal) error {
		signals = append(signals, fmt.Sprintf("%d:%s", pid, sig.String()))
		return nil
	}

	g := policy.NewGuard(config.DefaultConfig())
	g.SetProcRoot(procRoot)
	j := policy.NewJournal(t.TempDir(), nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: t.TempDir(), Guard: g, Journal: j})

	// Resume against protected/root process MUST be blocked fail-closed by CanAutoFreeze too.
	denied := reg.Execute(ctx, core.ToolCall{
		ID:        "res-deny",
		Name:      "freeze_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"op":"resume","name":"sshd"}`, sshdPID),
	}, true)
	if !denied.IsError || !strings.Contains(denied.Content, "policy") {
		t.Fatalf("expected resume against protected sshd PID denied, got %+v", denied)
	}
	if len(signals) != 0 {
		t.Fatalf("denied resume still sent signals: %v", signals)
	}

	// Resume against eligible non-protected non-interactive process succeeds.
	ok := reg.Execute(ctx, core.ToolCall{
		ID:        "res-ok",
		Name:      "freeze_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"op":"resume","name":"miner"}`, minerPID),
	}, true)
	if ok.IsError {
		t.Fatalf("expected resume on eligible miner PID to succeed, got %+v", ok)
	}
	if !slices.Contains(signals, fmt.Sprintf("%d:%s", minerPID, syscall.SIGCONT.String())) {
		t.Fatalf("expected SIGCONT sent to miner PID, got %v", signals)
	}
}
