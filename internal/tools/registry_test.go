package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func TestRegistryEnforcesReadOnlyAndNoBash(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()

	cfg := config.DefaultConfig()
	guard := policy.NewGuard(cfg)
	journal := policy.NewJournal(tmp, st, 5)
	journal.SetUseSystemdRun(false)
	defer journal.Close()

	reg := NewRegistry(Deps{
		NodeID:  "node-1",
		DataDir: tmp,
		Store:   st,
		Guard:   guard,
		Journal: journal,
	})

	// Verify zero arbitrary shell execution tools exist.
	for _, forbidden := range []string{"bash", "sh", "shell", "exec", "run_command", "raw_shell"} {
		if _, ok := reg.Get(forbidden); ok {
			t.Fatalf("forbidden arbitrary shell tool %q must not be registered", forbidden)
		}
	}

	// Verify every registered action tool is strictly blocked when allowAction=false.
	actionSpecs := reg.List(core.ToolModeAction)
	if len(actionSpecs) < 7 {
		t.Fatalf("expected >= 7 action tools, got %d", len(actionSpecs))
	}
	for _, sp := range actionSpecs {
		res := reg.Execute(ctx, core.ToolCall{ID: "c1", Name: sp.Name, Arguments: "{}"}, false)
		if !res.IsError || !strings.Contains(res.Content, "read-only mode") {
			t.Fatalf("expected action tool %q blocked in read-only mode, got %+v", sp.Name, res)
		}
	}

	roSpecs := reg.List(core.ToolModeReadOnly)
	if len(roSpecs) < 15 {
		t.Fatalf("expected 15 read-only tools, got %d", len(roSpecs))
	}

	// PolicyGuard blocks banning loopback even when allowAction=true.
	res := reg.Execute(ctx, core.ToolCall{
		ID:        "c2",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"127.0.0.1"}`,
	}, true)
	if !res.IsError || !strings.Contains(res.Content, "policy denied") {
		t.Fatalf("expected firewall_action block_ip 127.0.0.1 denied by PolicyGuard, got %+v", res)
	}

	// PolicyGuard blocks stopping sshd even when allowAction=true.
	res2 := reg.Execute(ctx, core.ToolCall{
		ID:        "c3",
		Name:      "systemd_action",
		Arguments: `{"op":"stop","unit":"sshd.service"}`,
	}, true)
	if !res2.IsError || !strings.Contains(res2.Content, "policy denied") {
		t.Fatalf("expected systemd_action stop sshd denied by PolicyGuard, got %+v", res2)
	}
}

func TestRegistryRedactsOutputsAndSavesEvidence(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	secret := "sk-proj-" + "1234567890abcdefghijklmnopQRSTUVWXYZ"

	reg := NewEmptyRegistry(policy.NewGuard(config.DefaultConfig()), policy.NewRedactor())
	reg.Register(&funcTool{
		spec: core.ToolSpec{Name: "leak_test", Mode: core.ToolModeReadOnly},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			return "found key=" + secret, nil
		},
	})
	res := reg.Execute(ctx, core.ToolCall{ID: "r1", Name: "leak_test"}, false)
	if res.IsError || strings.Contains(res.Content, secret) || !strings.Contains(res.Content, "[REDACTED:openai_key:") {
		t.Fatalf("expected redacted tool output, got %+v", res)
	}

	// Forensic vault save_evidence test
	st := store.NewMemoryStore()
	defer st.Close()
	sampleFile := filepath.Join(tmp, "sample.txt")
	_ = os.WriteFile(sampleFile, []byte("TOKEN="+secret+"\n"), 0o600)

	fullReg := NewRegistry(Deps{NodeID: "node-1", DataDir: tmp, Store: st, Guard: policy.NewGuard(config.DefaultConfig())})
	evRes := fullReg.Execute(ctx, core.ToolCall{
		ID:        "ev1",
		Name:      "save_evidence",
		Arguments: `{"incident_id":"inc-1","path":"` + sampleFile + `"}`,
	}, true)
	if evRes.IsError {
		t.Fatalf("save_evidence failed: %+v", evRes)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(evRes.Content), &parsed); err != nil {
		t.Fatal(err)
	}
	evPath, _ := parsed["path"].(string)
	data, err := os.ReadFile(evPath)
	if err != nil {
		t.Fatalf("expected evidence file %s: %v", evPath, err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("raw secret leaked into evidence bundle!")
	}
}

func TestUndoActionTool(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()

	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := NewRegistry(Deps{NodeID: "node-1", DataDir: tmp, Store: st, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})
	called := false
	j.RegisterReverter("custom_op", func(ctx context.Context, rec core.ActionRecord) error {
		called = true
		return nil
	})
	rec, err := j.RecordAndArm(ctx, "inc-1", "node-1", "custom_op", "tgt", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	res := reg.Execute(ctx, core.ToolCall{ID: "u1", Name: "undo_action", Arguments: `{"action_id":"` + rec.ID + `"}`}, true)
	if res.IsError || !called {
		t.Fatalf("undo_action tool failed: called=%v res=%+v", called, res)
	}
}

func TestRegistryParameterConfusionAndSecurityHardening(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()
	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Store: st, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	// Parameter-confusion anti-lockout bypass must be blocked.
	cases := []struct {
		tool string
		args string
	}{
		{"systemd_action", `{"target":"nginx","op":"stop","unit":"sshd.service"}`},
		{"firewall_action", `{"target":"203.0.113.55","op":"block_ip","ip":"127.0.0.1"}`},
		{"docker_action", `{"target":"web","op":"stop","container":"vigil"}`},
		{"systemd_action", `{not-json`},
	}
	for _, tc := range cases {
		res := reg.Execute(ctx, core.ToolCall{ID: "pc", Name: tc.tool, Arguments: tc.args}, true)
		if !res.IsError {
			t.Fatalf("expected %s(%s) rejected, got ok: %+v", tc.tool, tc.args, res)
		}
	}

	// http_probe authority confusion & non-loopback check_proxy blocked.
	r1 := reg.Execute(ctx, core.ToolCall{ID: "hp", Name: "http_probe", Arguments: `{"host":"127.0.0.1","port":80,"path":"@evil.com/"}`}, false)
	if !r1.IsError {
		t.Fatalf("expected http_probe @evil.com rejected, got %+v", r1)
	}
	r2 := reg.Execute(ctx, core.ToolCall{ID: "cp", Name: "check_proxy", Arguments: `{"host":"8.8.8.8","port":1080}`}, false)
	if !r2.IsError {
		t.Fatalf("expected check_proxy non-loopback rejected, got %+v", r2)
	}
	// Flag injection rejected.
	r3 := reg.Execute(ctx, core.ToolCall{ID: "rl", Name: "read_logs", Arguments: `{"unit":"-f"}`}, false)
	if !r3.IsError {
		t.Fatalf("expected read_logs leading-dash unit rejected, got %+v", r3)
	}
	// read_config_snippet blocks .key/.pem/id_ed25519 and sshd_config* prefix bypass.
	for _, p := range []string{"/etc/ssh/sshd_config_backup", "/etc/nginx/ssl/server.key", "/etc/nginx/ssl/server.pem", "/etc/nginx/id_ed25519"} {
		r := reg.Execute(ctx, core.ToolCall{ID: "rc", Name: "read_config_snippet", Arguments: `{"path":"` + p + `"}`}, false)
		if !r.IsError {
			t.Fatalf("expected read_config_snippet(%s) denied, got %+v", p, r)
		}
	}
	// docker_action reverter must be registered (no "no reverter registered" error on restart no-op undo).
	rec, err := j.RecordAndArm(ctx, "inc-d", "n1", "docker_action", "web", map[string]any{"op": "restart", "container": "web"}, map[string]any{"op": "restart", "container": "web"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, rec.ID); err != nil {
		t.Fatalf("expected docker_action reverter registered, got err: %v", err)
	}
}
