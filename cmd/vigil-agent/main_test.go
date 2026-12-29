package main

import (
	"bytes"
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"vigil/internal/core"
)

type fakeToolReg struct {
	lastCall       core.ToolCall
	lastAllow      bool
	calls          int
	supportedTools map[string]bool
}

func (f *fakeToolReg) Register(core.Tool) {}
func (f *fakeToolReg) Get(name string) (core.Tool, bool) {
	if f.supportedTools != nil && f.supportedTools[name] {
		return &agentControlTool{spec: core.ToolSpec{Name: name, Mode: core.ToolModeAction}}, true
	}
	return nil, false
}
func (f *fakeToolReg) List(core.ToolMode) []core.ToolSpec { return nil }
func (f *fakeToolReg) ListAll() []core.ToolSpec           { return nil }
func (f *fakeToolReg) Execute(_ context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	f.calls++
	f.lastCall = call
	f.lastAllow = allowAction
	return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
}

func TestAgentVersionAndFlags(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out.String(), "vigil-agent ") {
			t.Fatalf("run(%v) stdout = %q", args, out.String())
		}
	}

	var out bytes.Buffer
	opts, helped, err := parseFlags([]string{"--config", "/etc/vigil/node.yaml", "--execd-socket", "/run/vigil/execd.sock"}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags err=%v helped=%v", err, helped)
	}
	if opts.ConfigPath != "/etc/vigil/node.yaml" || opts.ExecdSocket != "/run/vigil/execd.sock" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
}

func TestAgentCommandRegistryFailClosed(t *testing.T) {
	inner := &fakeToolReg{}
	reg := newAgentCommandRegistry(inner, nil, nil)

	// Fail closed: run_tool with outer allowAction=false must NOT grant inner allowAction=true.
	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-1",
		Name:      "run_tool",
		Arguments: `{"tool":"firewall_action","args":{"op":"block_ip","ip":"203.0.113.1"},"allow_action":true}`,
	}, false)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.Content)
	}
	if inner.lastAllow {
		t.Fatal("expected inner allowAction=false when outer allowAction=false")
	}

	// Both outer and inner allowAction=true allows privileged dispatch.
	res2 := reg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-2",
		Name:      "run_tool",
		Arguments: `{"tool":"firewall_action","args":{"op":"block_ip","ip":"203.0.113.1"},"allow_action":true}`,
	}, true)
	if res2.IsError || !inner.lastAllow || inner.lastCall.Name != "firewall_action" {
		t.Fatalf("unexpected result: res=%+v allow=%v call=%+v", res2, inner.lastAllow, inner.lastCall)
	}

	// Rejects recursive run_tool targeting itself.
	bad := reg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-bad",
		Name:      "run_tool",
		Arguments: `{"tool":"run_tool","args":{}}`,
	}, true)
	if !bad.IsError {
		t.Fatal("expected recursive run_tool target to be rejected")
	}

	// scan handler returns count envelope.
	reg.SetScanHandlers(func(context.Context) (int, error) { return 3, nil }, nil)
	scanRes := reg.Execute(context.Background(), core.ToolCall{ID: "s-1", Name: "scan"}, false)
	if scanRes.IsError {
		t.Fatalf("scan failed: %s", scanRes.Content)
	}
	var payload map[string]int
	if err := json.Unmarshal([]byte(scanRes.Content), &payload); err != nil || payload["signals"] != 3 {
		t.Fatalf("unexpected scan payload: %s", scanRes.Content)
	}

	// confirm_action delegates to inner (e.g. execd.DelegatingRegistry) when inner supports it,
	// and still fails closed when allowAction=false.
	inner.supportedTools = map[string]bool{"confirm_action": true}
	confirmDenied := reg.Execute(context.Background(), core.ToolCall{
		ID:        "cf-denied",
		Name:      "confirm_action",
		Arguments: `{"action_id":"act-123"}`,
	}, false)
	if !confirmDenied.IsError {
		t.Fatal("expected confirm_action to fail closed in read-only mode")
	}
	confirmOK := reg.Execute(context.Background(), core.ToolCall{
		ID:        "cf-ok",
		Name:      "confirm_action",
		Arguments: `{"action_id":"act-123"}`,
	}, true)
	if confirmOK.IsError || inner.lastCall.Name != "confirm_action" || !inner.lastAllow {
		t.Fatalf("expected confirm_action delegated to inner registry, got res=%+v call=%+v allow=%v", confirmOK, inner.lastCall, inner.lastAllow)
	}
}

func TestAgentNonLinuxGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux guard applies only when GOOS != linux")
	}
	var out, errBuf bytes.Buffer
	err := run([]string{"--config", "/tmp/config.yaml"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "Linux hosts only") {
		t.Fatalf("expected Linux-only error, got %v", err)
	}
}
