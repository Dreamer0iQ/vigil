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
	st, err := store.Open(filepath.Join(tmp, "vigil.db"))
	if err != nil {
		t.Fatal(err)
	}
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
	st, err := store.Open(filepath.Join(tmp, "ev.db"))
	if err != nil {
		t.Fatal(err)
	}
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
	st, err := store.Open(filepath.Join(tmp, "u.db"))
	if err != nil {
		t.Fatal(err)
	}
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
