package execd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

type stubRegistry struct {
	calls     atomic.Int32
	lastCall  core.ToolCall
	lastAllow bool
	mode      core.ToolMode
	result    core.ToolResult
}

func (s *stubRegistry) Register(core.Tool) {}
func (s *stubRegistry) Get(name string) (core.Tool, bool) {
	m := s.mode
	if m == "" {
		m = core.ToolModeAction
	}
	return &stubModeTool{name: name, mode: m}, true
}

type stubModeTool struct {
	name string
	mode core.ToolMode
}

func (s *stubModeTool) Spec() core.ToolSpec {
	return core.ToolSpec{Name: s.name, Mode: s.mode}
}
func (s *stubModeTool) Execute(_ context.Context, _ json.RawMessage) (string, error) {
	return "{}", nil
}
func (s *stubRegistry) List(core.ToolMode) []core.ToolSpec { return nil }
func (s *stubRegistry) ListAll() []core.ToolSpec           { return nil }
func (s *stubRegistry) Execute(_ context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	s.calls.Add(1)
	s.lastCall = call
	s.lastAllow = allowAction
	if s.result.Content == "" && !s.result.IsError {
		return core.ToolResult{
			CallID:  call.ID,
			Name:    call.Name,
			Content: `{"ok":true,"args":` + call.Arguments + `}`,
		}
	}
	res := s.result
	res.CallID = call.ID
	res.Name = call.Name
	return res
}

func shortSockPath(t *testing.T) string {
	t.Helper()
	// macOS sockaddr_un.sun_path is strictly limited to 104 bytes.
	dir, err := os.MkdirTemp("", "vx-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "e.sock")
}

func startTestServer(t *testing.T, cfg ServerConfig) (*Server, string, context.CancelFunc) {
	t.Helper()
	if cfg.SocketPath == "" {
		cfg.SocketPath = shortSockPath(t)
	}
	if cfg.SocketGID == 0 {
		cfg.SocketGID = -1
	}
	if cfg.Guard == nil {
		cfg.Guard = policy.NewGuard(config.DefaultConfig())
	}
	if cfg.Registry == nil {
		cfg.Registry = &stubRegistry{}
	}
	if len(cfg.AllowedUIDs) == 0 && !cfg.AllowRoot {
		cfg.AllowedUIDs = []uint32{1000}
	}
	if cfg.PeerCredFunc == nil {
		cfg.PeerCredFunc = func(*net.UnixConn) (PeerCred, error) {
			return PeerCred{PID: 4242, UID: 1000, GID: 1000}, nil
		}
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	return srv, cfg.SocketPath, cancel
}

func TestNewServerFailClosed(t *testing.T) {
	reg := &stubRegistry{}
	guard := policy.NewGuard(config.DefaultConfig())

	if _, err := NewServer(ServerConfig{Registry: reg, AllowedUIDs: []uint32{1000}}); err == nil {
		t.Fatal("expected error when PolicyGuard is nil")
	}
	if _, err := NewServer(ServerConfig{Guard: guard, AllowedUIDs: []uint32{1000}}); err == nil {
		t.Fatal("expected error when ToolRegistry is nil")
	}
	if _, err := NewServer(ServerConfig{Guard: guard, Registry: reg}); err == nil {
		t.Fatal("expected error when neither AllowedUIDs nor AllowRoot is configured")
	}
}

func TestUnixSocketRoundtripAndPermissions(t *testing.T) {
	reg := &stubRegistry{}
	relay := NewFanotifyRelay([]string{"/etc/vigil"})
	_, sockPath, _ := startTestServer(t, ServerConfig{
		Registry:    reg,
		Fanotify:    relay,
		AllowedUIDs: []uint32{1000},
		Version:     "v0.9.0-test",
		PeerCredFunc: func(*net.UnixConn) (PeerCred, error) {
			return PeerCred{PID: 7777, UID: 1000, GID: 1000}, nil
		},
	})

	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o660 {
		t.Fatalf("socket mode = %#o, want 0660", perm)
	}

	client := NewClient(sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	health, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if health.Status != "ok" || health.PeerUID != 1000 || health.PeerPID != 7777 || health.Version != "v0.9.0-test" {
		t.Fatalf("unexpected health info: %+v", health)
	}

	fStatus, err := client.FanotifyStatus(ctx)
	if err != nil {
		t.Fatalf("FanotifyStatus: %v", err)
	}
	if len(fStatus.WatchedPaths) != 1 || fStatus.WatchedPaths[0] != "/etc/vigil" {
		t.Fatalf("unexpected fanotify status: %+v", fStatus)
	}

	res := client.ExecuteAction(ctx, core.ToolCall{
		ID:        "call-1",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.55"}`,
	})
	if res.IsError {
		t.Fatalf("ExecuteAction returned error: %s", res.Content)
	}
	if !reg.lastAllow || reg.lastCall.Name != "firewall_action" || reg.calls.Load() != 1 {
		t.Fatalf("unexpected registry dispatch: allow=%v call=%+v count=%d", reg.lastAllow, reg.lastCall, reg.calls.Load())
	}
}

func TestStreamMaydayEventsRoundtrip(t *testing.T) {
	relay := NewFanotifyRelay([]string{"/etc/vigil"})
	_, sockPath, _ := startTestServer(t, ServerConfig{
		Fanotify: relay,
	})

	client := NewClient(sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	gotCh := make(chan MaydayEvent, 2)
	streamErr := make(chan error, 1)
	go func() {
		streamErr <- client.StreamMaydayEvents(ctx, func(ev MaydayEvent) {
			gotCh <- ev
		})
	}()

	// Wait briefly for subscription to register before emitting.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		relay.mu.RLock()
		nSubs := len(relay.subscribers)
		relay.mu.RUnlock()
		if nSubs > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	want := MaydayEvent{
		Path:     "/var/lib/vigil/keys/node.key",
		PID:      1337,
		Process:  "cat",
		Access:   "read",
		Severity: "critical",
		Backend:  "fanotify",
	}
	relay.Emit(want)

	select {
	case got := <-gotCh:
		if got.Path != want.Path || got.PID != want.PID || got.Process != want.Process {
			t.Fatalf("got event %+v, want %+v", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for streamed MaydayEvent")
	}

	cancel()
	if err := <-streamErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("StreamMaydayEvents err = %v, want context.Canceled", err)
	}
}

func TestPeerCredEnforcement(t *testing.T) {
	t.Run("rejects unauthorized UID before RPC", func(t *testing.T) {
		reg := &stubRegistry{}
		_, sockPath, _ := startTestServer(t, ServerConfig{
			Registry:    reg,
			AllowedUIDs: []uint32{1000},
			PeerCredFunc: func(*net.UnixConn) (PeerCred, error) {
				return PeerCred{PID: 999, UID: 2000, GID: 2000}, nil
			},
		})
		client := NewClient(sockPath)
		if _, err := client.Ping(context.Background()); err == nil || !strings.Contains(err.Error(), "unauthorized") {
			t.Fatalf("expected unauthorized error, got %v", err)
		}
		res := client.ExecuteAction(context.Background(), core.ToolCall{
			Name:      "firewall_action",
			Arguments: `{"op":"block_ip","ip":"203.0.113.55"}`,
		})
		if !res.IsError || !strings.Contains(res.Content, "not permitted") {
			t.Fatalf("expected unauthorized action rejection, got %+v", res)
		}
		if reg.calls.Load() != 0 {
			t.Fatalf("registry invoked %d times despite rejected peer", reg.calls.Load())
		}
	})

	t.Run("rejects root UID 0 unless AllowRoot is true", func(t *testing.T) {
		_, sockPath, _ := startTestServer(t, ServerConfig{
			AllowedUIDs: []uint32{1000},
			AllowRoot:   false,
			PeerCredFunc: func(*net.UnixConn) (PeerCred, error) {
				return PeerCred{PID: 100, UID: 0, GID: 0}, nil
			},
		})
		if _, err := NewClient(sockPath).Ping(context.Background()); err == nil {
			t.Fatal("expected UID 0 to be rejected when AllowRoot=false")
		}
	})

	t.Run("allows root UID 0 when AllowRoot is true", func(t *testing.T) {
		_, sockPath, _ := startTestServer(t, ServerConfig{
			AllowRoot: true,
			PeerCredFunc: func(*net.UnixConn) (PeerCred, error) {
				return PeerCred{PID: 100, UID: 0, GID: 0}, nil
			},
		})
		health, err := NewClient(sockPath).Ping(context.Background())
		if err != nil {
			t.Fatalf("expected UID 0 allowed when AllowRoot=true, got %v", err)
		}
		if health.PeerUID != 0 {
			t.Fatalf("peer_uid = %d, want 0", health.PeerUID)
		}
	})

	t.Run("fails closed on peercred lookup error", func(t *testing.T) {
		_, sockPath, _ := startTestServer(t, ServerConfig{
			AllowedUIDs: []uint32{1000},
			PeerCredFunc: func(*net.UnixConn) (PeerCred, error) {
				return PeerCred{}, ErrPeerCredUnsupported
			},
		})
		if _, err := NewClient(sockPath).Ping(context.Background()); err == nil {
			t.Fatal("expected fail-closed error when peercred fails")
		}
	})
}

func TestPolicyGuardAndArgValidation(t *testing.T) {
	reg := &stubRegistry{}
	_, sockPath, _ := startTestServer(t, ServerConfig{
		Registry: reg,
	})
	client := NewClient(sockPath)
	ctx := context.Background()

	deniedCases := []struct {
		name    string
		tool    string
		args    string
		wantSub string
	}{
		{
			name:    "policy denies closing SSH port 22",
			tool:    "firewall_action",
			args:    `{"op":"close_port","port":22,"proto":"tcp"}`,
			wantSub: "policy",
		},
		{
			name:    "policy denies blocking loopback IP",
			tool:    "firewall_action",
			args:    `{"op":"block_ip","ip":"127.0.0.1"}`,
			wantSub: "policy",
		},
		{
			name:    "policy denies stopping sshd",
			tool:    "systemd_action",
			args:    `{"op":"stop","unit":"sshd.service"}`,
			wantSub: "policy",
		},
		{
			name:    "policy denies killing PID 1",
			tool:    "kill_process",
			args:    `{"pid":1}`,
			wantSub: "policy",
		},
		{
			name:    "policy denies kernel package upgrade",
			tool:    "patch_package",
			args:    `{"package":"linux-image-generic"}`,
			wantSub: "policy",
		},
		{
			name:    "policy denies shell command pattern in arg",
			tool:    "systemd_action",
			args:    `{"op":"restart","unit":"nginx; rm -rf /"}`,
			wantSub: "policy",
		},
		{
			name:    "rejects non-lowercase JSON key",
			tool:    "firewall_action",
			args:    `{"Op":"block_ip","ip":"203.0.113.10"}`,
			wantSub: "non-lowercase",
		},
		{
			name:    "rejects duplicate case-folded JSON keys",
			tool:    "firewall_action",
			args:    `{"ip":"203.0.113.10","IP":"127.0.0.1"}`,
			wantSub: "non-lowercase",
		},
		{
			name:    "rejects unicode case-folding confusable key",
			tool:    "systemd_action",
			args:    "{\"\u017fervice\":\"sshd\"}",
			wantSub: "confusable|case-folding|non-ASCII",
		},
		{
			name:    "rejects non-object JSON args",
			tool:    "firewall_action",
			args:    `["block_ip"]`,
			wantSub: "JSON object",
		},
		{
			name:    "rejects raw shell tool not in allowlist",
			tool:    "bash",
			args:    `{"cmd":"id"}`,
			wantSub: "not in privileged allowlist",
		},
		{
			name:    "rejects read-only log tool not in allowlist",
			tool:    "read_logs",
			args:    `{"path":"/var/log/auth.log"}`,
			wantSub: "not in privileged allowlist",
		},
		{
			name:    "rejects uppercase tool name",
			tool:    "FIREWALL_ACTION",
			args:    `{"op":"block_ip","ip":"203.0.113.10"}`,
			wantSub: "not in privileged allowlist",
		},
	}

	for _, tc := range deniedCases {
		t.Run(tc.name, func(t *testing.T) {
			res := client.ExecuteAction(ctx, core.ToolCall{
				ID:        tc.name,
				Name:      tc.tool,
				Arguments: tc.args,
			})
			if !res.IsError {
				t.Fatalf("expected error for %s, got success: %s", tc.name, res.Content)
			}
			matched := false
			for _, sub := range strings.Split(tc.wantSub, "|") {
				if strings.Contains(strings.ToLower(res.Content), strings.ToLower(sub)) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("content %q missing expected substring %q", res.Content, tc.wantSub)
			}
		})
	}

	if reg.calls.Load() != 0 {
		t.Fatalf("registry should never have been invoked for denied requests, got %d calls", reg.calls.Load())
	}
}

func TestMalformedAndOversizedFrames(t *testing.T) {
	_, sockPath, _ := startTestServer(t, ServerConfig{})

	t.Run("oversized length header rejected without OOM", func(t *testing.T) {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], MaxFrameBytes+1)
		if _, err := conn.Write(hdr[:]); err != nil {
			t.Fatalf("write oversized header: %v", err)
		}
		var resp Response
		if err := readJSONFrame(conn, &resp, MaxFrameBytes); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.OK || resp.Code != ErrCodeFrameTooLarge {
			t.Fatalf("got resp=%+v, want OK=false Code=%s", resp, ErrCodeFrameTooLarge)
		}
	})

	t.Run("zero-length frame rejected", func(t *testing.T) {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		var hdr [4]byte
		if _, err := conn.Write(hdr[:]); err != nil {
			t.Fatalf("write zero header: %v", err)
		}
		var resp Response
		if err := readJSONFrame(conn, &resp, MaxFrameBytes); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.OK || resp.Code != ErrCodeInvalidRequest {
			t.Fatalf("got resp=%+v, want invalid_request", resp)
		}
	})

	t.Run("malformed JSON rejected", func(t *testing.T) {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		if err := writeFrame(conn, []byte(`{not-valid-json`), MaxFrameBytes); err != nil {
			t.Fatalf("write bad json: %v", err)
		}
		var resp Response
		if err := readJSONFrame(conn, &resp, MaxFrameBytes); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.OK || resp.Code != ErrCodeInvalidRequest {
			t.Fatalf("got resp=%+v, want invalid_request", resp)
		}
	})

	t.Run("unknown fields in RPC request rejected", func(t *testing.T) {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		if err := writeFrame(conn, []byte(`{"version":1,"op":"ping","evil":"inject"}`), MaxFrameBytes); err != nil {
			t.Fatalf("write unknown-field json: %v", err)
		}
		var resp Response
		if err := readJSONFrame(conn, &resp, MaxFrameBytes); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.OK || resp.Code != ErrCodeInvalidRequest {
			t.Fatalf("got resp=%+v, want invalid_request", resp)
		}
	})

	t.Run("writeFrame and readFrame enforce 256 KiB cap directly", func(t *testing.T) {
		var buf bytes.Buffer
		big := bytes.Repeat([]byte("a"), MaxFrameBytes+1)
		if err := writeFrame(&buf, big, MaxFrameBytes); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("writeFrame err = %v, want ErrFrameTooLarge", err)
		}
		if err := writeFrame(&buf, nil, MaxFrameBytes); !errors.Is(err, ErrEmptyFrame) {
			t.Fatalf("writeFrame empty err = %v, want ErrEmptyFrame", err)
		}
	})
}

func TestSocketSymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "execd.sock")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		SocketPath:  linkPath,
		SocketGID:   -1,
		Guard:       policy.NewGuard(config.DefaultConfig()),
		Registry:    &stubRegistry{},
		AllowedUIDs: []uint32{1000},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); !errors.Is(err, ErrSocketSymlink) {
		t.Fatalf("Listen on symlink err = %v, want ErrSocketSymlink", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink target should not have been removed: %v", err)
	}
}

func TestDelegatingRegistry(t *testing.T) {
	remoteReg := &stubRegistry{}
	_, sockPath, _ := startTestServer(t, ServerConfig{
		Registry: remoteReg,
	})
	client := NewClient(sockPath)

	localReg := &stubRegistry{
		mode:   core.ToolModeReadOnly,
		result: core.ToolResult{Content: `{"source":"local-readonly"}`},
	}
	del := NewDelegatingRegistry(localReg, client)

	// Read-only tool stays local.
	roRes := del.Execute(context.Background(), core.ToolCall{
		ID:        "ro-1",
		Name:      "list_ports",
		Arguments: `{}`,
	}, false)
	if roRes.IsError || !strings.Contains(roRes.Content, "local-readonly") {
		t.Fatalf("read-only tool did not run locally: %+v", roRes)
	}
	if remoteReg.calls.Load() != 0 {
		t.Fatalf("read-only tool should not hit execd")
	}

	// Privileged action denied fail-closed when allowAction=false.
	deniedRes := del.Execute(context.Background(), core.ToolCall{
		ID:        "act-denied",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.10"}`,
	}, false)
	if !deniedRes.IsError || !strings.Contains(deniedRes.Content, "read-only mode") {
		t.Fatalf("expected read-only denial, got %+v", deniedRes)
	}
	if remoteReg.calls.Load() != 0 {
		t.Fatalf("denied action should not hit execd")
	}

	// Privileged action delegated over Unix socket when allowAction=true.
	okRes := del.Execute(context.Background(), core.ToolCall{
		ID:        "act-ok",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.10"}`,
	}, true)
	if okRes.IsError {
		t.Fatalf("delegated action failed: %+v", okRes)
	}
	if remoteReg.calls.Load() != 1 || !remoteReg.lastAllow {
		t.Fatalf("expected 1 remote execd call with allowAction=true, got count=%d allow=%v", remoteReg.calls.Load(), remoteReg.lastAllow)
	}
}

func TestExecuteActionRedactsSecrets(t *testing.T) {
	reg := &stubRegistry{
		result: core.ToolResult{
			Content: `{"output":"leaked Authorization: Bearer supersecret_token_1234567890"}`,
		},
	}
	_, sockPath, _ := startTestServer(t, ServerConfig{
		Registry: reg,
	})
	res := NewClient(sockPath).ExecuteAction(context.Background(), core.ToolCall{
		ID:        "red-1",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.55"}`,
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.Content)
	}
	if strings.Contains(res.Content, "supersecret_token_1234567890") {
		t.Fatalf("expected secret token to be redacted, got %s", res.Content)
	}
}

func TestConfirmActionOverUnixSocketDisarmsDeadman(t *testing.T) {
	dataDir := t.TempDir()
	guard := policy.NewGuard(config.DefaultConfig())
	journal := policy.NewJournal(dataDir, nil, 1)
	journal.SetUseSystemdRun(false)
	journal.SetDeadmanDuration(120 * time.Millisecond)
	defer journal.Close()

	var reverted atomic.Int32
	journal.SetOnReverted(func(core.ActionRecord) {
		reverted.Add(1)
	})

	var revertCmds atomic.Int32
	reg := NewPrivilegedRegistry(PrivilegedDeps{
		NodeID:  "node-dm",
		DataDir: dataDir,
		Guard:   guard,
		Journal: journal,
		LookPath: func(bin string) (string, error) {
			if bin == "ufw" {
				return "/usr/sbin/ufw", nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
			if name == "ufw" && len(args) > 0 && args[0] == "delete" {
				revertCmds.Add(1)
			}
			return []byte("Rule added"), nil
		},
	})

	_, sockPath, _ := startTestServer(t, ServerConfig{
		Guard:    guard,
		Registry: reg,
	})
	client := NewClient(sockPath)
	ctx := context.Background()

	// 1. Apply network firewall action over Unix socket (arms Dead-Man timer inside execd).
	applyRes := client.ExecuteAction(ctx, core.ToolCall{
		ID:        "dm-fw-1",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.88"}`,
	})
	if applyRes.IsError {
		t.Fatalf("firewall_action failed: %s", applyRes.Content)
	}
	var out struct {
		ActionID string `json:"action_id"`
	}
	if err := json.Unmarshal([]byte(applyRes.Content), &out); err != nil || out.ActionID == "" {
		t.Fatalf("missing action_id in response: %s", applyRes.Content)
	}

	// 2. Confirm action over Unix socket to disarm execd's Dead-Man timer.
	confirmRes := client.ExecuteAction(ctx, core.ToolCall{
		ID:        "dm-confirm-1",
		Name:      "confirm_action",
		Arguments: `{"action_id":"` + out.ActionID + `"}`,
	})
	if confirmRes.IsError {
		t.Fatalf("confirm_action over execd failed: %s", confirmRes.Content)
	}

	// 3. Wait past the 120ms dead-man window and verify action was NOT auto-reverted.
	time.Sleep(220 * time.Millisecond)
	if reverted.Load() != 0 || revertCmds.Load() != 0 {
		t.Fatalf("confirmed action should NOT auto-revert: reverted=%d revertCmds=%d", reverted.Load(), revertCmds.Load())
	}
}
