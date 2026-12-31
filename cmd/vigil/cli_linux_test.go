//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/app"
	"vigil/internal/bus"
	"vigil/internal/cli"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func TestResolveConfigPathAndGlobalFlag(t *testing.T) {
	explicit := "/custom/path/vigil.yaml"
	if got := app.ResolveConfigPath(explicit); got != explicit {
		t.Fatalf("ResolveConfigPath explicit: got %q, want %q", got, explicit)
	}

	if got := app.ResolveConfigPath(""); got == "" {
		t.Fatalf("ResolveConfigPath default returned empty path")
	}

	flagPath, _, _, _, rest, err := extractGlobalFlags([]string{"status", "--config", "/tmp/c.yaml"})
	if err != nil || flagPath != "/tmp/c.yaml" || len(rest) != 1 || rest[0] != "status" {
		t.Fatalf("extractGlobalFlags trailing: got (%q, %v, %v)", flagPath, rest, err)
	}

	flagPath, _, _, _, rest, err = extractGlobalFlags([]string{"-c=/tmp/d.yaml", "scan"})
	if err != nil || flagPath != "/tmp/d.yaml" || len(rest) != 1 || rest[0] != "scan" {
		t.Fatalf("extractGlobalFlags equals: got (%q, %v, %v)", flagPath, rest, err)
	}

	for _, bad := range [][]string{
		{"status", "--config"},
		{"status", "-c"},
		{"--config", "--help"},
		{"--config=", "status"},
		{"-c=", "status"},
	} {
		if _, _, _, _, _, err := extractGlobalFlags(bad); err == nil {
			t.Fatalf("expected error for dangling config flag %v", bad)
		}
	}
}

func TestLocalDialAddrAndRunWorkAPI(t *testing.T) {
	if got := localDialAddr("0.0.0.0:9090"); got != "127.0.0.1:9090" {
		t.Fatalf("expected 127.0.0.1:9090, got %q", got)
	}
	if got := localDialAddr("[::]:9090"); got != "[::1]:9090" {
		t.Fatalf("expected [::1]:9090, got %q", got)
	}
	if got := localDialAddr("127.0.0.1:8080"); got != "127.0.0.1:8080" {
		t.Fatalf("expected 127.0.0.1:8080, got %q", got)
	}

	var gotAuth string
	var gotMinutes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/work" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			Minutes int `json:"minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotMinutes = body.Minutes
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"phase":"deploying","until":"2026-12-20T13:00:00Z"}`))
	}))
	defer srv.Close()

	listen := strings.TrimPrefix(srv.URL, "http://")
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--web-listen", listen,
		"--web-token", "test-tok-123",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}

	if err := runWork(cfgPath, []string{"45m"}); err != nil {
		t.Fatalf("runWork failed: %v", err)
	}
	if gotAuth != "Bearer test-tok-123" {
		t.Fatalf("expected Bearer test-tok-123, got %q", gotAuth)
	}
	if gotMinutes != 45 {
		t.Fatalf("expected minutes=45, got %d", gotMinutes)
	}
}

func TestRunNodesRePinAPI(t *testing.T) {
	var gotAuth, gotPath, gotSHA string
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var body struct {
			BinarySHA256 string `json:"binary_sha256"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotSHA = body.BinarySHA256
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"node": map[string]any{
				"id":            "msk-node-1",
				"status":        "online",
				"binary_sha256": body.BinarySHA256,
			},
		})
	}))
	defer srv.Close()

	listen := strings.TrimPrefix(srv.URL, "http://")
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "hub",
		"--web-listen", listen,
		"--web-token", "hub-tok-456",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}

	validSHA := strings.Repeat("a1", 32)
	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1", "--sha256", "abc123def"}); err == nil {
		t.Fatalf("expected invalid short --sha256 to be rejected")
	}
	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1", "--sha256", validSHA}); err != nil {
		t.Fatalf("vigil nodes re-pin with --sha256 failed: %v", err)
	}
	if calls != 1 || gotAuth != "Bearer hub-tok-456" || gotPath != "/api/nodes/msk-node-1/repin" || gotSHA != validSHA {
		t.Fatalf("unexpected first call: calls=%d auth=%q path=%q sha=%q", calls, gotAuth, gotPath, gotSHA)
	}

	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1"}); err != nil {
		t.Fatalf("vigil nodes re-pin without --sha256 failed: %v", err)
	}
	if calls != 2 || gotSHA != "" {
		t.Fatalf("unexpected second call: calls=%d sha=%q", calls, gotSHA)
	}
}

func TestStyleGlyphAndFormattingHelpers(t *testing.T) {
	if cli.GlyphBrand != "◎" {
		t.Fatalf("expected Sentinel Radar GlyphBrand ◎, got %q", cli.GlyphBrand)
	}

	var buf bytes.Buffer
	st := cli.Styler{Color: true}
	st.Header(&buf, "test")
	st.Header(&buf, "")
	st.OK(&buf, "ready %d", 1)
	st.Info(&buf, "note %s", "x")
	st.Warn(&buf, "caution")
	st.Fail(&buf, "error")
	st.Section(&buf, "Section")
	out := buf.String()
	if !strings.Contains(out, "◎") || !strings.Contains(out, "\x1b[32m") || !strings.Contains(out, "\x1b[31m") {
		t.Fatalf("unexpected styled output: %q", out)
	}

	// Non-TTY buffer must disable colors.
	plain := cli.NewStyler(&buf)
	if plain.Color {
		t.Fatalf("expected color=false for bytes.Buffer")
	}
	if got := plain.Wrap("31", "text"); got != "text" {
		t.Fatalf("expected plain text, got %q", got)
	}

	// Verify HumanBytes across units.
	cases := []struct {
		in   uint64
		want string
	}{
		{512, "512B"},
		{2048, "2K"},
		{5 * 1024 * 1024, "5M"},
		{2 * 1024 * 1024 * 1024, "2.0G"},
		{3 * 1024 * 1024 * 1024 * 1024, "3.0T"},
	}
	for _, tc := range cases {
		if got := cli.HumanBytes(tc.in); got != tc.want {
			t.Errorf("HumanBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Verify SeverityBadge & Truncate.
	for _, sev := range []string{"critical", "high", "warn", "info"} {
		if b := cli.SeverityBadge(plain, sev); !strings.Contains(b, strings.ToUpper(sev)) {
			t.Errorf("SeverityBadge(%q) = %q", sev, b)
		}
	}
	if got := cli.Truncate("hello world\nline2", 10); got != "hello w..." {
		t.Errorf("Truncate = %q, want %q", got, "hello w...")
	}
	if got := cli.Truncate("short", 20); got != "short" {
		t.Errorf("Truncate short = %q", got)
	}
}

func TestCLICommandsDispatchAndDiagnostics(t *testing.T) {
	hubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local hub stub: %v", err)
	}
	defer hubLn.Close()
	go func() {
		for {
			c, aErr := hubLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tmp := t.TempDir()
	nodeCfg := filepath.Join(tmp, "node.yaml")
	if err := runSetup(nodeCfg, []string{
		"--join", "wss://" + hubLn.Addr().String(),
		"--node-name", "diag-node",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}

	// Main CLI dispatch smoke tests (offline-safe; no outbound OSV/LLM/PG network calls).
	for _, args := range [][]string{
		{},
		{"version"},
		{"--version"},
		{"help"},
		{"-h"},
		{"-c", nodeCfg, "doctor"},
		{"-c", nodeCfg, "status"},
		{"-c", nodeCfg, "work", "15m"},
	} {
		if err := run(args); err != nil {
			t.Errorf("run(%v) failed: %v", args, err)
		}
	}

	// probeFanotify runs cleanly on Linux (returns nil or EPERM/ENOSYS).
	_ = probeFanotify()

	// Error paths for main/work/undo/nodes.
	for _, args := range [][]string{
		{"nonexistent-cmd"},
		{"-c", nodeCfg, "work", "not-a-dur"},
		{"-c", nodeCfg, "work", "-5m"},
		{"-c", nodeCfg, "undo"},
		{"-c", nodeCfg, "nodes"},
		{"-c", nodeCfg, "nodes", "unknown-sub"},
		{"-c", nodeCfg, "nodes", "re-pin"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1", "--sha256"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1", "--bad-flag"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1", "extra-arg"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1"}, // node role cannot re-pin
	} {
		if err := run(args); err == nil {
			t.Errorf("expected error for run(%v), got nil", args)
		}
	}

	// Unreachable daemon for runWork on solo role must return a non-zero error.
	soloCfg := filepath.Join(tmp, "solo-work.yaml")
	if err := runSetup(soloCfg, []string{
		"--role", "solo",
		"--web-listen", "127.0.0.1:1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runWork(soloCfg, []string{"10m"}); err == nil {
		t.Fatalf("expected runWork to return non-zero error when daemon is unreachable, got nil")
	}
}

func TestDoctorReturnsNonZeroErrorOnFailure(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "doctor-fail.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--db-host", "127.0.0.1",
		"--db-port", "1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}
	err := runDoctor(cfgPath)
	if err == nil {
		t.Fatalf("expected runDoctor to return non-zero error when PostgreSQL check fails, got nil")
	}
	if !strings.Contains(err.Error(), "failing check") {
		t.Fatalf("unexpected error message from runDoctor: %v", err)
	}
}

func TestWorkAndRePinUseHTTPSWhenTLSCertConfigured(t *testing.T) {
	var workCalled, repinCalled bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tls-cli-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/work":
			workCalled = true
			_ = json.NewEncoder(w).Encode(map[string]any{"phase": "work", "until": "2026-12-20T19:00:00Z"})
		case "/api/nodes/edge-tls-1/repin":
			repinCalled = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":   true,
				"node": core.NodeInfo{ID: "edge-tls-1", Status: core.NodeStatusOnline, BinarySHA256: strings.Repeat("ab", 32)},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "web.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ts.Certificate().Raw,
	})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "hub-tls.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "hub",
		"--web-listen", strings.TrimPrefix(ts.URL, "https://"),
		"--web-token", "tls-cli-secret",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Web.TLSCertPath = certPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	if err := runWork(cfgPath, []string{"20m"}); err != nil {
		t.Fatalf("runWork over HTTPS failed: %v", err)
	}
	if !workCalled {
		t.Fatalf("expected runWork to hit HTTPS /api/work")
	}

	if err := runNodesRePin(cfgPath, []string{"edge-tls-1", "--sha256", strings.Repeat("ab", 32)}); err != nil {
		t.Fatalf("runNodesRePin over HTTPS failed: %v", err)
	}
	if !repinCalled {
		t.Fatalf("expected runNodesRePin to hit HTTPS /api/nodes/edge-tls-1/repin")
	}
}

func TestRunUndoFallsBackToDiskWhenPostgresUnreachable(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	snapshotsDir := filepath.Join(dataDir, "snapshots")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a harmless sleep child process and pause it so the real freeze_process reverter can SIGCONT it.
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP child: %v", err)
	}

	childStartTime := readTestProcStartTime(t, cmd.Process.Pid)
	actionID := "act-deadman-pg-down"
	undoExp := time.Now().UTC().Add(1 * time.Hour)
	rec := core.ActionRecord{
		ID:            actionID,
		NodeID:        "solo-host",
		ActionType:    "freeze_process",
		Target:        fmt.Sprintf("pid:%d", cmd.Process.Pid),
		ParamsJSON:    fmt.Sprintf(`{"pid":%d,"op":"freeze"}`, cmd.Process.Pid),
		SnapshotJSON:  fmt.Sprintf(`{"pid":%d,"op":"freeze","starttime":%d}`, cmd.Process.Pid, childStartTime),
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     time.Now().UTC(),
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(snapshotsDir, actionID+".json")
	if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Configure solo role pointing at an unreachable PostgreSQL port.
	cfgPath := filepath.Join(tmp, "solo-undo.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--node-name", "solo-host",
		"--db-host", "127.0.0.1",
		"--db-port", "1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = dataDir
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// runUndo must succeed by falling back to disk-snapshot Journal when PostgreSQL is unreachable.
	if err := runUndo(cfgPath, []string{actionID}); err != nil {
		t.Fatalf("runUndo failed when Postgres unreachable: %v", err)
	}

	updatedRaw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read updated snapshot: %v", err)
	}
	var updated core.ActionRecord
	if err := json.Unmarshal(updatedRaw, &updated); err != nil {
		t.Fatalf("unmarshal updated snapshot: %v", err)
	}
	if updated.Status != core.ActionStatusUndone {
		t.Fatalf("expected action status %q after disk fallback undo, got %q", core.ActionStatusUndone, updated.Status)
	}
}

func TestRunHealthcheckHTTPAndHTTPSAndErrors(t *testing.T) {
	tmp := t.TempDir()

	// 1. Healthy HTTP /api/health -> exit 0 (nil error).
	httpOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer httpOK.Close()

	cfgHTTP := filepath.Join(tmp, "http-ok.yaml")
	if err := runSetup(cfgHTTP, []string{
		"--role", "solo",
		"--web-listen", strings.TrimPrefix(httpOK.URL, "http://"),
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-c", cfgHTTP, "healthcheck", "--timeout", "2s"}); err != nil {
		t.Fatalf("expected HTTP healthcheck to succeed, got %v", err)
	}

	// 2. Unhealthy HTTP 503 -> non-zero error.
	http503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer http503.Close()

	cfg503 := filepath.Join(tmp, "http-503.yaml")
	if err := runSetup(cfg503, []string{
		"--role", "solo",
		"--web-listen", strings.TrimPrefix(http503.URL, "http://"),
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(cfg503, nil); err == nil {
		t.Fatalf("expected HTTP 503 healthcheck to fail, got nil")
	}

	// 3. Healthy HTTPS with pinned local TLS certificate -> exit 0 (nil error).
	httpsOK := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer httpsOK.Close()

	certPath := filepath.Join(tmp, "health.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpsOK.Certificate().Raw})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgHTTPS := filepath.Join(tmp, "https-ok.yaml")
	if err := runSetup(cfgHTTPS, []string{
		"--role", "solo",
		"--web-listen", strings.TrimPrefix(httpsOK.URL, "https://"),
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgHTTPS)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Web.TLSCertPath = certPath
	if err := cfg.Save(cfgHTTPS); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(cfgHTTPS, []string{"--timeout=2s"}); err != nil {
		t.Fatalf("expected HTTPS healthcheck to succeed, got %v", err)
	}

	// 4. Unreachable daemon & bad flags -> non-zero error.
	cfgDown := filepath.Join(tmp, "down.yaml")
	if err := runSetup(cfgDown, []string{
		"--role", "solo",
		"--web-listen", "127.0.0.1:1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(cfgDown, nil); err == nil {
		t.Fatalf("expected unreachable healthcheck to fail, got nil")
	}
	if err := runHealthcheck(cfgHTTP, []string{"--bad-flag"}); err == nil {
		t.Fatalf("expected invalid flag to fail, got nil")
	}
	if err := runHealthcheck(cfgHTTP, []string{"--timeout", "not-a-dur"}); err == nil {
		t.Fatalf("expected invalid timeout to fail, got nil")
	}
}

func readTestProcStartTime(t *testing.T, pid int) uint64 {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}
	line := strings.TrimSpace(string(raw))
	idx := strings.LastIndexByte(line, ')')
	if idx < 0 || idx+1 >= len(line) {
		t.Fatalf("malformed /proc/%d/stat: %q", pid, line)
	}
	fields := strings.Fields(line[idx+1:])
	if len(fields) <= 19 {
		t.Fatalf("truncated /proc/%d/stat (%d fields)", pid, len(fields))
	}
	st, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || st == 0 {
		t.Fatalf("invalid starttime %q in /proc/%d/stat: %v", fields[19], pid, err)
	}
	return st
}

type noopCloser struct{ closed bool }

func (n *noopCloser) Close() error {
	n.closed = true
	return nil
}

func TestRunMigrateCommand(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Database.DSN = "postgres://vigil_migrator:secret@127.0.0.1:5432/vigil?sslmode=disable"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	origOpen := migrateOpenFn
	t.Cleanup(func() { migrateOpenFn = origOpen })

	var capturedDSN string
	closer := &noopCloser{}
	migrateOpenFn = func(_ context.Context, dsn string) (interface{ Close() error }, error) {
		capturedDSN = dsn
		return closer, nil
	}

	if err := runMigrate(cfgPath, nil); err != nil {
		t.Fatalf("runMigrate failed: %v", err)
	}
	if !closer.closed {
		t.Fatalf("expected store to be closed after migrate")
	}
	if !strings.Contains(capturedDSN, "vigil_migrator") {
		t.Fatalf("unexpected DSN passed to migrateOpenFn: %q", capturedDSN)
	}

	// --db-url override works even on role: node config.
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	nodeCfg := config.DefaultConfig()
	nodeCfg.Role = core.RoleNode
	if err := nodeCfg.Save(nodeCfgPath); err != nil {
		t.Fatal(err)
	}
	if err := runMigrate(nodeCfgPath, nil); err == nil || !strings.Contains(err.Error(), "role=node") {
		t.Fatalf("expected role=node error without --db-url, got: %v", err)
	}
	if err := runMigrate(nodeCfgPath, []string{"--db-url", "postgres://override:pw@127.0.0.1:5432/vigil?sslmode=disable"}); err != nil {
		t.Fatalf("runMigrate with --db-url failed: %v", err)
	}
	if !strings.Contains(capturedDSN, "override") {
		t.Fatalf("expected overridden DSN, got %q", capturedDSN)
	}

	// Propagates DB open error cleanly without leaking password.
	migrateOpenFn = func(_ context.Context, _ string) (interface{ Close() error }, error) {
		return nil, errors.New("connection refused")
	}
	err := runMigrate(cfgPath, nil)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("expected connection refused error, got: %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaked DB password: %v", err)
	}
}

func TestHealthcheckRoleAwareNodeAndDB503(t *testing.T) {
	tmp := t.TempDir()
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	nodeDataDir := filepath.Join(tmp, "data")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.DataDir = nodeDataDir
	cfg.Hub.URL = "wss://hub.example.com:8443"
	cfg.Hub.KeyPath = app.NodeKeyPath(cfg)
	if err := cfg.Save(nodeCfgPath); err != nil {
		t.Fatal(err)
	}

	fakeProc := filepath.Join(tmp, "proc")
	if err := os.MkdirAll(fakeProc, 0o755); err != nil {
		t.Fatal(err)
	}
	origProc := nodeHealthcheckProcRoot
	nodeHealthcheckProcRoot = fakeProc
	t.Cleanup(func() { nodeHealthcheckProcRoot = origProc })

	// Missing node key -> fails.
	if err := runHealthcheck(nodeCfgPath, nil); err == nil || !strings.Contains(err.Error(), "node key missing") {
		t.Fatalf("expected missing node key error, got: %v", err)
	}

	// Create node keypair, but no vigil start process -> fails.
	if _, _, err := hub.LoadOrCreateKeyPair(cfg.Hub.KeyPath); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(nodeCfgPath, nil); err == nil || !strings.Contains(err.Error(), "no running vigil start") {
		t.Fatalf("expected no running vigil start error, got: %v", err)
	}

	// Zombie vigil start process -> still fails.
	pidDir := filepath.Join(fakeProc, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/bin/vigil\x00start\x00--config\x00/etc/vigil/config.yaml\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("4242 (vigil) Z 1 1 1 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(nodeCfgPath, nil); err == nil {
		t.Fatalf("expected zombie vigil process to fail healthcheck")
	}

	// Live sleeping/running vigil start process -> passes!
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("4242 (vigil) S 1 1 1 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(nodeCfgPath, nil); err != nil {
		t.Fatalf("expected healthy node healthcheck to pass, got: %v", err)
	}

	// Solo/hub healthcheck fails when /api/health returns 503 (DB unreachable).
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false,"db":"unreachable"}`))
	}))
	defer ts.Close()
	soloCfgPath := filepath.Join(tmp, "solo.yaml")
	soloCfg := config.DefaultConfig()
	soloCfg.Role = core.RoleSolo
	soloCfg.Web.Listen = strings.TrimPrefix(ts.URL, "http://")
	if err := soloCfg.Save(soloCfgPath); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(soloCfgPath, nil); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("expected HTTP 503 failure on solo healthcheck, got: %v", err)
	}
}

func TestGlobalLogLevelFlagAndEnv(t *testing.T) {
	cfgPath, _, lvl, logFmt, rest, err := extractGlobalFlags([]string{"--log-level", "debug", "--log-format", "json", "-c", "/tmp/a.yaml", "start"})
	if err != nil {
		t.Fatalf("extractGlobalFlags: %v", err)
	}
	if cfgPath != "/tmp/a.yaml" || lvl != "debug" || logFmt != "json" || len(rest) != 1 || rest[0] != "start" {
		t.Fatalf("unexpected extracted flags: cfg=%q lvl=%q fmt=%q rest=%v", cfgPath, lvl, logFmt, rest)
	}

	_, _, lvl, logFmt, rest, err = extractGlobalFlags([]string{"start", "--log-level=warn", "--log-format=text"})
	if err != nil || lvl != "warn" || logFmt != "text" || len(rest) != 1 || rest[0] != "start" {
		t.Fatalf("unexpected --log-level=warn result: lvl=%q fmt=%q rest=%v err=%v", lvl, logFmt, rest, err)
	}

	if _, _, _, _, _, err := extractGlobalFlags([]string{"--log-level"}); err == nil {
		t.Fatalf("expected error for dangling --log-level")
	}
	if _, _, _, _, _, err := extractGlobalFlags([]string{"--log-format"}); err == nil {
		t.Fatalf("expected error for dangling --log-format")
	}

	t.Setenv("VIGIL_LOG_LEVEL", "error")
	if err := cli.ConfigureLogger("", ""); err != nil {
		t.Fatalf("ConfigureLogger env error: %v", err)
	}
	if slog.Default().Enabled(context.Background(), slog.LevelWarn) || !slog.Default().Enabled(context.Background(), slog.LevelError) {
		t.Fatalf("expected slog level=error from VIGIL_LOG_LEVEL")
	}

	// Flag overrides env.
	if err := cli.ConfigureLogger("debug", "json"); err != nil {
		t.Fatalf("ConfigureLogger flag debug/json: %v", err)
	}
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		t.Fatalf("expected slog level=debug from flag")
	}

	// Restore default info/text level.
	if err := cli.ConfigureLogger("info", "text"); err != nil {
		t.Fatalf("ConfigureLogger info: %v", err)
	}
	if err := cli.ConfigureLogger("verbose", ""); err == nil {
		t.Fatalf("expected error for invalid log level")
	}
	if err := cli.ConfigureLogger("info", "xml"); err == nil {
		t.Fatalf("expected error for invalid log format")
	}
}

func TestStatusJSONOutput(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "node.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "edge-json-1"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runStatus(cfgPath, []string{"--json"})
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if runErr != nil {
		t.Fatalf("runStatus --json failed: %v", runErr)
	}
	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("invalid json output %q: %v", buf.String(), err)
	}
	if out["role"] != "node" || out["node_name"] != "edge-json-1" || out["data_dir"] != cfg.DataDir {
		t.Fatalf("unexpected status --json identity fields: %v", out)
	}
	for _, key := range []string{"status", "cpu_pct", "mem_pct", "disk_pct", "listening_ports"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("status --json missing %q key: %v", key, out)
		}
	}
}

type fakeRePinStore struct {
	nodes         map[string]*core.NodeInfo
	incidents     map[string]core.Incident
	getErr        error
	listErr       error
	listErrStatus string
	updateErr     error
	upsertErr     error
	closed        bool
}

func (f *fakeRePinStore) GetNode(_ context.Context, id string) (*core.NodeInfo, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	n, ok := f.nodes[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := *n
	return &cp, nil
}

func (f *fakeRePinStore) UpsertNode(_ context.Context, node *core.NodeInfo) error {
	if f.upsertErr != nil {
		return f.upsertErr
	}
	cp := *node
	f.nodes[node.ID] = &cp
	return nil
}

func (f *fakeRePinStore) ListIncidents(_ context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	if f.listErr != nil && (f.listErrStatus == "" || f.listErrStatus == filter.Status) {
		return nil, f.listErr
	}
	var out []core.Incident
	for _, inc := range f.incidents {
		if filter.NodeID != "" && inc.NodeID != filter.NodeID {
			continue
		}
		if filter.Status != "" && inc.Status != filter.Status {
			continue
		}
		out = append(out, inc)
	}
	return out, nil
}

func (f *fakeRePinStore) UpdateIncidentStatus(_ context.Context, id, status string) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	inc, ok := f.incidents[id]
	if !ok {
		return core.ErrNotFound
	}
	inc.Status = status
	f.incidents[id] = inc
	return nil
}

func (f *fakeRePinStore) Close() error {
	f.closed = true
	return nil
}

func TestOfflineRePinFailClosedAndIncidentHandling(t *testing.T) {
	ctx := context.Background()
	validSHA := strings.Repeat("a1", 32)
	upperSHA := strings.ToUpper(validSHA)

	// 1. Invalid SHA-256 must be rejected before touching the store.
	stBad := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"node-1": {ID: "node-1", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("00", 32)},
		},
	}
	for _, bad := range []string{"abc123", strings.Repeat("z", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		if _, _, _, err := rePinNodeOffline(ctx, stBad, "node-1", bad); err == nil {
			t.Fatalf("expected error for invalid sha256 %q, got nil", bad)
		}
	}
	if stBad.nodes["node-1"].Status != core.NodeStatusTampered {
		t.Fatalf("invalid sha256 modified node status: %q", stBad.nodes["node-1"].Status)
	}

	// 2. DB error on ListIncidents MUST fail closed and NEVER clear NodeStatusTampered.
	stErr := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"node-err": {ID: "node-err", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("11", 32)},
		},
		listErr:       errors.New("postgres timeout"),
		listErrStatus: core.IncidentStatusResolving,
	}
	if _, _, _, err := rePinNodeOffline(ctx, stErr, "node-err", validSHA); err == nil {
		t.Fatalf("expected error when ListIncidents fails")
	}
	if stErr.nodes["node-err"].Status != core.NodeStatusTampered {
		t.Fatalf("fail-open bug: ListIncidents error cleared NodeStatusTampered to %q", stErr.nodes["node-err"].Status)
	}

	// 3. DB error on UpdateIncidentStatus MUST fail closed and NEVER clear NodeStatusTampered.
	stUpdErr := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"node-upd": {ID: "node-upd", Status: core.NodeStatusTampered},
		},
		incidents: map[string]core.Incident{
			"inc-bin": {ID: "inc-bin", NodeID: "node-upd", Fingerprint: "binary_sha256:node-upd", Status: core.IncidentStatusOpen},
		},
		updateErr: errors.New("write failed"),
	}
	if _, _, _, err := rePinNodeOffline(ctx, stUpdErr, "node-upd", validSHA); err == nil {
		t.Fatalf("expected error when UpdateIncidentStatus fails")
	}
	if stUpdErr.nodes["node-upd"].Status != core.NodeStatusTampered {
		t.Fatalf("fail-open bug: UpdateIncidentStatus error cleared NodeStatusTampered to %q", stUpdErr.nodes["node-upd"].Status)
	}

	// 4. Open log_tampering or resolving node_identity_tampered MUST keep NodeStatusTampered
	// while still resolving binary_sha256 incidents (open + resolving) and pinning the hash.
	for _, tc := range []struct {
		name     string
		tamperFP string
		tamperSt string
	}{
		{"open_log_tampering", "log_tampering:node-keep", core.IncidentStatusOpen},
		{"resolving_identity_tamper", "node_identity_tampered:node-keep", core.IncidentStatusResolving},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeRePinStore{
				nodes: map[string]*core.NodeInfo{
					"node-keep": {ID: "node-keep", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("22", 32)},
				},
				incidents: map[string]core.Incident{
					"inc-bin-open":      {ID: "inc-bin-open", NodeID: "node-keep", Fingerprint: "binary_sha256:node-keep", Status: core.IncidentStatusOpen},
					"inc-bin-resolving": {ID: "inc-bin-resolving", NodeID: "node-keep", Fingerprint: "binary_sha256:node-keep", Status: core.IncidentStatusResolving},
					"inc-non-bin":       {ID: "inc-non-bin", NodeID: "node-keep", Fingerprint: tc.tamperFP, Status: tc.tamperSt},
				},
			}
			node, resolved, keptTampered, err := rePinNodeOffline(ctx, st, "node-keep", upperSHA)
			if err != nil {
				t.Fatalf("rePinNodeOffline: %v", err)
			}
			if !keptTampered || node.Status != core.NodeStatusTampered || st.nodes["node-keep"].Status != core.NodeStatusTampered {
				t.Fatalf("expected NodeStatusTampered to remain due to %s, got status=%q kept=%v", tc.tamperFP, node.Status, keptTampered)
			}
			if node.BinarySHA256 != validSHA {
				t.Fatalf("expected lowercased sha256 %q, got %q", validSHA, node.BinarySHA256)
			}
			if resolved != 2 {
				t.Fatalf("expected 2 resolved binary incidents (open+resolving), got %d", resolved)
			}
			if st.incidents["inc-bin-open"].Status != core.IncidentStatusResolved ||
				st.incidents["inc-bin-resolving"].Status != core.IncidentStatusResolved {
				t.Fatalf("expected both open & resolving binary incidents resolved: %+v", st.incidents)
			}
			if st.incidents["inc-non-bin"].Status != tc.tamperSt {
				t.Fatalf("non-binary tamper incident should remain %q, got %q", tc.tamperSt, st.incidents["inc-non-bin"].Status)
			}
		})
	}

	// 5. Clean tampered node (only binary_sha256 open+resolving incidents) transitions to offline
	// and resolves both incidents, exercised end-to-end via runNodesRePin fallback.
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Web.Listen = "127.0.0.1:1" // unreachable so runNodesRePin falls back to offline DB
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	stClean := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"edge-ok": {ID: "edge-ok", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("33", 32)},
		},
		incidents: map[string]core.Incident{
			"b1": {ID: "b1", NodeID: "edge-ok", Fingerprint: "binary_sha256:edge-ok", Status: core.IncidentStatusOpen},
			"b2": {ID: "b2", NodeID: "edge-ok", Fingerprint: "binary_sha256:edge-ok", Status: core.IncidentStatusResolving},
		},
	}
	origOpen := rePinStoreOpenFn
	rePinStoreOpenFn = func(_ context.Context, _ string) (rePinStore, error) {
		return stClean, nil
	}
	t.Cleanup(func() { rePinStoreOpenFn = origOpen })

	if err := runNodesRePin(cfgPath, []string{"edge-ok", "--sha256", upperSHA}); err != nil {
		t.Fatalf("runNodesRePin offline fallback failed: %v", err)
	}
	if !stClean.closed {
		t.Fatalf("expected offline store to be closed")
	}
	if stClean.nodes["edge-ok"].Status != core.NodeStatusOffline {
		t.Fatalf("expected clean node status=offline, got %q", stClean.nodes["edge-ok"].Status)
	}
	if stClean.nodes["edge-ok"].BinarySHA256 != validSHA {
		t.Fatalf("expected sha256=%q, got %q", validSHA, stClean.nodes["edge-ok"].BinarySHA256)
	}
	if stClean.incidents["b1"].Status != core.IncidentStatusResolved || stClean.incidents["b2"].Status != core.IncidentStatusResolved {
		t.Fatalf("expected both open & resolving binary incidents resolved, got %+v", stClean.incidents)
	}
}

type fakeStatusStore struct {
	counts map[string]int
	spend  *core.DailySpend
	closed bool
}

func (f *fakeStatusStore) CountIncidentsByStatus(context.Context) (map[string]int, error) {
	return f.counts, nil
}

func (f *fakeStatusStore) GetDailySpend(context.Context, string) (*core.DailySpend, error) {
	return f.spend, nil
}

func (f *fakeStatusStore) Close() error {
	f.closed = true
	return nil
}

func TestStatusJSONIncludesDBMetricsAndInstallShCompat(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "solo.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "prod-eu-1"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "postgres"
	cfg.Provider.DailyBudgetUSD = 5.0
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	fakeSt := &fakeStatusStore{
		counts: map[string]int{
			core.IncidentStatusOpen:      2,
			core.IncidentStatusResolving: 1,
			core.IncidentStatusResolved:  9,
		},
		spend: &core.DailySpend{
			Date:     time.Now().UTC().Format("2006-01-02"),
			TotalUSD: 0.3456,
		},
	}
	origOpen := statusStoreOpenFn
	statusStoreOpenFn = func(_ context.Context, _ string) (statusStore, error) {
		return fakeSt, nil
	}
	t.Cleanup(func() { statusStoreOpenFn = origOpen })

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runStatus(cfgPath, []string{"--json"})
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if runErr != nil {
		t.Fatalf("runStatus --json failed: %v", runErr)
	}
	if !fakeSt.closed {
		t.Fatalf("expected statusStore to be closed")
	}

	raw := buf.String()
	// Ensure install.sh top-level keys appear once with exact values.
	if strings.Count(raw, `"role"`) != 1 || strings.Count(raw, `"node_name"`) != 1 || strings.Count(raw, `"data_dir"`) != 1 {
		t.Fatalf("expected unique role/node_name/data_dir keys for install.sh compatibility, got: %s", raw)
	}

	var parsed struct {
		Role           string   `json:"role"`
		NodeName       string   `json:"node_name"`
		DataDir        string   `json:"data_dir"`
		Status         string   `json:"status"`
		CPUPct         float64  `json:"cpu_pct"`
		MemPct         float64  `json:"mem_pct"`
		DiskPct        float64  `json:"disk_pct"`
		ListeningPorts int      `json:"listening_ports"`
		OpenIncidents  *int     `json:"open_incidents"`
		DailySpendUSD  *float64 `json:"daily_spend_usd"`
		DailyBudgetUSD float64  `json:"daily_budget_usd"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json %q: %v", raw, err)
	}
	if parsed.Role != "solo" || parsed.NodeName != "prod-eu-1" || parsed.DataDir != cfg.DataDir {
		t.Fatalf("identity mismatch: %+v", parsed)
	}
	if parsed.Status == "" {
		t.Fatalf("expected non-empty survival status")
	}
	if parsed.OpenIncidents == nil || *parsed.OpenIncidents != 3 {
		t.Fatalf("expected open_incidents=3 (open+resolving), got %v", parsed.OpenIncidents)
	}
	if parsed.DailySpendUSD == nil || *parsed.DailySpendUSD != 0.3456 {
		t.Fatalf("expected daily_spend_usd=0.3456, got %v", parsed.DailySpendUSD)
	}
	if parsed.DailyBudgetUSD != 5.0 {
		t.Fatalf("expected daily_budget_usd=5.0, got %v", parsed.DailyBudgetUSD)
	}
}

func TestLogFormatJSONAndEnv(t *testing.T) {
	var jsonBuf bytes.Buffer
	jLog := slog.New(cli.NewLogHandler(&jsonBuf, slog.LevelInfo, "json"))
	jLog.Info("hello vigil", "node", "edge-1")

	var payload map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &payload); err != nil {
		t.Fatalf("expected valid JSON log line, got %q: %v", jsonBuf.String(), err)
	}
	if payload["msg"] != "hello vigil" || payload["node"] != "edge-1" {
		t.Fatalf("unexpected JSON log payload: %v", payload)
	}

	var textBuf bytes.Buffer
	tLog := slog.New(cli.NewLogHandler(&textBuf, slog.LevelInfo, "text"))
	tLog.Info("hello text", "node", "edge-2")
	if !strings.Contains(textBuf.String(), `msg="hello text"`) || !strings.Contains(textBuf.String(), "node=edge-2") {
		t.Fatalf("unexpected text log output: %q", textBuf.String())
	}

	t.Setenv("VIGIL_LOG_FORMAT", "json")
	if err := cli.ConfigureLogger("info", ""); err != nil {
		t.Fatalf("ConfigureLogger with VIGIL_LOG_FORMAT=json failed: %v", err)
	}
	if _, ok := slog.Default().Handler().(*slog.JSONHandler); !ok {
		t.Fatalf("expected *slog.JSONHandler when VIGIL_LOG_FORMAT=json, got %T", slog.Default().Handler())
	}

	// Flag overrides env.
	if err := cli.ConfigureLogger("info", "text"); err != nil {
		t.Fatalf("ConfigureLogger flag override to text failed: %v", err)
	}
	if _, ok := slog.Default().Handler().(*slog.TextHandler); !ok {
		t.Fatalf("expected *slog.TextHandler when --log-format=text overrides env, got %T", slog.Default().Handler())
	}
}

func TestRunUndoFreshFallbackTimeoutAfterPrimaryStarvation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	dataDir := filepath.Join(tmp, "data")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.DataDir = dataDir
	cfg.NodeName = "undo-timeout-test"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	// Create a real file-snapshot journal record on disk so UndoAction can revert it cleanly.
	snapshotsDir := filepath.Join(dataDir, "snapshots")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		t.Fatalf("mkdir snapshots: %v", err)
	}
	actionID := "act-r6-timeout-1"
	exp := time.Now().UTC().Add(time.Hour)
	rec := core.ActionRecord{
		ID:            actionID,
		NodeID:        cfg.NodeName,
		ActionType:    "test_noop_revert",
		Target:        "demo-target",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &exp,
		CreatedAt:     time.Now().UTC(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if err := os.WriteFile(filepath.Join(snapshotsDir, actionID+".json"), raw, 0o600); err != nil {
		t.Fatalf("write rollback snapshot: %v", err)
	}

	origPrimary := undoPrimaryTimeout
	origFallback := undoFallbackTimeout
	origBuild := undoBuildSubsystems
	defer func() {
		undoPrimaryTimeout = origPrimary
		undoFallbackTimeout = origFallback
		undoBuildSubsystems = origBuild
	}()

	undoPrimaryTimeout = 40 * time.Millisecond
	undoFallbackTimeout = 5 * time.Second

	var primaryTimedOut bool
	var fallbackRemaining time.Duration
	undoBuildSubsystems = func(ctx context.Context, c *config.Config, path string, withDB bool) (*app.Subsystems, error) {
		if withDB {
			// Simulate a TCP-blackholed PostgreSQL host exhausting the entire primary sub-context.
			<-ctx.Done()
			primaryTimedOut = true
			return nil, ctx.Err()
		}
		if ctx.Err() != nil {
			t.Fatalf("fallback context already canceled: %v", ctx.Err())
		}
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatalf("expected deadline on fallback context")
		}
		fallbackRemaining = time.Until(dl)
		sub, bErr := app.BuildSubsystems(ctx, c, path, false)
		if bErr != nil {
			return nil, bErr
		}
		sub.Journal.RegisterReverter("test_noop_revert", func(rCtx context.Context, _ core.ActionRecord) error {
			if rCtx.Err() != nil {
				return rCtx.Err()
			}
			return nil
		})
		return sub, nil
	}

	if err := runUndo(cfgPath, []string{actionID}); err != nil {
		t.Fatalf("runUndo failed after primary DB timeout starvation: %v", err)
	}
	if !primaryTimedOut {
		t.Fatalf("expected primary DB build attempt to time out first")
	}
	if fallbackRemaining < 2*time.Second {
		t.Fatalf("expected fresh fallback deadline >= 2s, got %v", fallbackRemaining)
	}
}

func TestRunNodesRePinFreshFallbackTimeoutAfterHungDaemon(t *testing.T) {
	// Start a local HTTP server that hangs until released (simulating a hung local daemon).
	release := make(chan struct{})
	hungSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		hungSrv.Close()
	}()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Web.Listen = strings.TrimPrefix(hungSrv.URL, "http://")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	newSHA := strings.Repeat("c3", 32)
	fakeSt := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"edge-hung": {
				ID:           "edge-hung",
				Name:         "edge-hung",
				Status:       core.NodeStatusTampered,
				BinarySHA256: strings.Repeat("00", 32),
			},
		},
		incidents: map[string]core.Incident{},
	}

	origPrimary := rePinPrimaryTimeout
	origFallback := rePinFallbackTimeout
	origOpen := rePinStoreOpenFn
	defer func() {
		rePinPrimaryTimeout = origPrimary
		rePinFallbackTimeout = origFallback
		rePinStoreOpenFn = origOpen
	}()

	rePinPrimaryTimeout = 50 * time.Millisecond
	rePinFallbackTimeout = 5 * time.Second
	var fbRemaining time.Duration
	rePinStoreOpenFn = func(ctx context.Context, _ string) (rePinStore, error) {
		if ctx.Err() != nil {
			t.Fatalf("offline fallback context already canceled: %v", ctx.Err())
		}
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatalf("expected deadline on offline fallback context")
		}
		fbRemaining = time.Until(dl)
		return fakeSt, nil
	}

	if err := runNodesRePin(cfgPath, []string{"edge-hung", "--sha256", newSHA}); err != nil {
		t.Fatalf("runNodesRePin fallback failed after hung daemon: %v", err)
	}
	if fbRemaining < 2*time.Second {
		t.Fatalf("expected fresh fallback deadline >= 2s, got %v", fbRemaining)
	}
	if got := fakeSt.nodes["edge-hung"].BinarySHA256; got != newSHA {
		t.Fatalf("node BinarySHA256 = %q, want %q", got, newSHA)
	}
	if got := fakeSt.nodes["edge-hung"].Status; got != core.NodeStatusOffline {
		t.Fatalf("node Status = %q, want offline", got)
	}
}

type fakeStatusStoreR6 struct {
	counts map[string]int
}

func (f *fakeStatusStoreR6) CountIncidentsByStatus(_ context.Context) (map[string]int, error) {
	return f.counts, nil
}

func (f *fakeStatusStoreR6) GetDailySpend(_ context.Context, _ string) (*core.DailySpend, error) {
	return nil, nil
}

func (f *fakeStatusStoreR6) Close() error { return nil }

func TestRunStatusTextDisplaysOpenIncidents(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "status-text-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatalf("mkdir data dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "vigil.db"), nil, 0o600); err != nil {
		t.Fatalf("touch vigil.db: %v", err)
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	origOpen := statusStoreOpenFn
	defer func() { statusStoreOpenFn = origOpen }()
	statusStoreOpenFn = func(_ context.Context, _ string) (statusStore, error) {
		return &fakeStatusStoreR6{
			counts: map[string]int{
				core.IncidentStatusOpen:      3,
				core.IncidentStatusResolving: 1,
				core.IncidentStatusResolved:  12,
			},
		}, nil
	}

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := runStatus(cfgPath, nil)
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()

	if runErr != nil {
		t.Fatalf("runStatus text failed: %v", runErr)
	}
	out := buf.String()
	if !strings.Contains(out, "Open incidents") || !strings.Contains(out, "4") {
		t.Fatalf("expected vigil status text output to display Open incidents = 4, got:\n%s", out)
	}
}

func TestRunDoctorNodeRoleDiagnostics(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "node.yaml")
	dataDir := filepath.Join(tmp, "data")

	// 1. Healthy node configuration: hub.url reachable, Ed25519 key present with 0600 perms.
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "node-doc-1"
	cfg.DataDir = dataDir
	cfg.Hub.URL = "wss://" + ln.Addr().String()
	keyPath := app.NodeKeyPath(cfg)
	cfg.Hub.KeyPath = keyPath
	if _, _, kErr := hub.LoadOrCreateKeyPair(keyPath); kErr != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", kErr)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod key 0600: %v", err)
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	if err := runDoctor(cfgPath); err != nil {
		t.Fatalf("expected healthy node doctor to pass, got: %v", err)
	}

	// 2. Loose key permissions (0644) must fail doctor.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod key 0644: %v", err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected node doctor to fail with 0644 Ed25519 key permissions")
	}
	_ = os.Chmod(keyPath, 0o600)

	// 3. Unreachable hub endpoint must fail doctor.
	cfg.Hub.URL = "wss://127.0.0.1:1"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save unreachable config: %v", err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected node doctor to fail when hub endpoint is unreachable")
	}

	// 4. Empty hub.url must fail doctor.
	cfg.Hub.URL = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save empty hub.url config: %v", err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected node doctor to fail when hub.url is empty")
	}
}

func TestKeylessLocalLLMDetectionHelpers(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.ProviderConfig
		want bool
	}{
		{name: "ollama keyless", cfg: config.ProviderConfig{Preset: "ollama"}, want: true},
		{name: "vllm keyless", cfg: config.ProviderConfig{Preset: "vllm"}, want: true},
		{name: "lmstudio keyless", cfg: config.ProviderConfig{Preset: "lmstudio"}, want: true},
		{name: "local keyless", cfg: config.ProviderConfig{Preset: "local"}, want: true},
		{name: "custom loopback ipv4", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "http://127.0.0.1:11434/v1"}, want: true},
		{name: "custom localhost", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "http://localhost:8000/v1"}, want: true},
		{name: "custom loopback ipv6", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "http://[::1]:1234/v1"}, want: true},
		{name: "openrouter no key", cfg: config.ProviderConfig{Preset: "openrouter", BaseURL: "https://openrouter.ai/api/v1"}, want: false},
		{name: "openrouter with key", cfg: config.ProviderConfig{Preset: "openrouter", BaseURL: "https://openrouter.ai/api/v1", APIKey: "sk-or-test"}, want: true},
		{name: "custom remote no key", cfg: config.ProviderConfig{Preset: "custom", BaseURL: "https://api.example.com/v1"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasConfiguredLLM(tc.cfg); got != tc.want {
				t.Fatalf("hasConfiguredLLM(%+v) = %v, want %v", tc.cfg, got, tc.want)
			}
		})
	}
}

func TestRunDoctorKeylessLocalLLMConnectivity(t *testing.T) {
	// Mock local hub TCP listener so node-role doctor doesn't require PostgreSQL.
	hubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hub: %v", err)
	}
	defer hubLn.Close()
	go func() {
		for {
			c, aErr := hubLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var llmHits atomic.Int32
	var llmFail atomic.Bool
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		if llmFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"model loading"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"pong"}}],"usage":{"prompt_tokens":2,"completion_tokens":1}}`))
	}))
	defer llmSrv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "ollama-doctor.yaml")
	dataDir := filepath.Join(tmp, "data")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "doc-local-llm"
	cfg.DataDir = dataDir
	cfg.Hub.URL = "wss://" + hubLn.Addr().String()
	keyPath := app.NodeKeyPath(cfg)
	cfg.Hub.KeyPath = keyPath
	if _, _, kErr := hub.LoadOrCreateKeyPair(keyPath); kErr != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", kErr)
	}
	_ = os.Chmod(keyPath, 0o600)

	if err := cfg.ApplyPreset("ollama"); err != nil {
		t.Fatalf("ApplyPreset ollama: %v", err)
	}
	cfg.Provider.BaseURL = llmSrv.URL + "/v1"
	cfg.Provider.APIKey = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	if err := runDoctor(cfgPath); err != nil {
		t.Fatalf("expected runDoctor to succeed with reachable keyless ollama LLM, got: %v", err)
	}
	if llmHits.Load() < 1 {
		t.Fatalf("expected runDoctor to probe keyless local LLM endpoint, got 0 requests")
	}

	// When the local LLM fails, runDoctor must detect and report failure (not silently skip).
	llmFail.Store(true)
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected runDoctor to fail when keyless local LLM returns 503")
	}
}

func TestRunHuntKeylessLocalLLMRunsAgentInsteadOfFallback(t *testing.T) {
	var llmHits atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Return clean JSON verdict so agent finishes quickly with zero suspicious findings.
		resp := map[string]any{
			"id": "chatcmpl-hunt-1",
			"choices": []map[string]any{
				{
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"benign","severity":"info","title":"Clean host","summary":"No suspicious findings.","recommended_action":"observe"}`,
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 15},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer llmSrv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hunt-ollama.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "hunt-local-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := cfg.ApplyPreset("ollama"); err != nil {
		t.Fatalf("ApplyPreset ollama: %v", err)
	}
	cfg.Provider.BaseURL = llmSrv.URL + "/v1"
	cfg.Provider.APIKey = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	origBuild := huntBuildSubsystems
	defer func() { huntBuildSubsystems = origBuild }()
	huntBuildSubsystems = func(_ context.Context, c *config.Config, _ string, _ bool) (*app.Subsystems, error) {
		mem := store.NewMemoryStore()
		b := bus.New()
		guard := policy.NewGuard(c)
		reg := tools.NewRegistry(tools.Deps{Guard: guard})
		return &app.Subsystems{
			Config:   c,
			Store:    mem,
			Bus:      b,
			Guard:    guard,
			Registry: reg,
		}, nil
	}

	if err := runHunt(cfgPath); err != nil {
		t.Fatalf("runHunt with keyless ollama failed: %v", err)
	}
	if llmHits.Load() < 1 {
		t.Fatalf("expected runHunt to call keyless local LLM instead of falling back to runScan, got 0 LLM requests")
	}
}

type fakeSetCloudStore struct {
	nodes map[string]*core.NodeInfo
}

func (f *fakeSetCloudStore) SetNodeCloudBinding(_ context.Context, nodeID, provider, instanceID string) error {
	n, ok := f.nodes[nodeID]
	if !ok {
		return core.ErrNotFound
	}
	n.CloudProvider = provider
	n.CloudInstanceID = instanceID
	return nil
}

func (f *fakeSetCloudStore) GetNode(_ context.Context, id string) (*core.NodeInfo, error) {
	n, ok := f.nodes[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := *n
	return &cp, nil
}

func (f *fakeSetCloudStore) Close() error { return nil }

func TestRunNodesSetCloudHTTPAndFallback(t *testing.T) {
	// 1. Flag validation checks.
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", nil); err == nil {
		t.Fatalf("expected error on missing args")
	}
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", []string{"node-1", "--provider", "aws", "--instance", "i-123"}); err == nil {
		t.Fatalf("expected error on unsupported cloud provider")
	}
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", []string{"node-1", "--provider", "hetzner"}); err == nil {
		t.Fatalf("expected error on missing --instance")
	}
	if err := runNodesSetCloud("/tmp/nonexistent.yaml", []string{"node-1", "--clear", "--provider", "hetzner"}); err == nil {
		t.Fatalf("expected error when combining --clear with --provider")
	}

	// 2. HTTP primary path against mock Hub Web API.
	var (
		gotMethod, gotPath, gotAuth string
		gotBody                     map[string]string
		calls                       int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotBody = map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"node":{"id":"edge-eu-1","cloud_provider":"hetzner","cloud_instance_id":"123456"}}`))
	}))
	defer srv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Web.Listen = strings.TrimPrefix(srv.URL, "http://")
	cfg.Web.AuthToken = "hub-cloud-tok"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save hub config: %v", err)
	}

	if err := runNodes(cfgPath, []string{"set-cloud", "edge-eu-1", "--provider", "hetzner", "--instance", "123456"}); err != nil {
		t.Fatalf("runNodes set-cloud HTTP failed: %v", err)
	}
	if calls != 1 || gotMethod != http.MethodPost || gotPath != "/api/nodes/edge-eu-1/cloud" || gotAuth != "Bearer hub-cloud-tok" {
		t.Fatalf("unexpected HTTP request: calls=%d method=%s path=%s auth=%s", calls, gotMethod, gotPath, gotAuth)
	}
	if gotBody["provider"] != "hetzner" || gotBody["instance_id"] != "123456" {
		t.Fatalf("unexpected JSON body: %+v", gotBody)
	}

	// 3. --clear sends empty strings over HTTP.
	if err := runNodes(cfgPath, []string{"set-cloud", "edge-eu-1", "--clear"}); err != nil {
		t.Fatalf("runNodes set-cloud --clear failed: %v", err)
	}
	if gotBody["provider"] != "" || gotBody["instance_id"] != "" {
		t.Fatalf("expected empty provider/instance_id on --clear, got %+v", gotBody)
	}

	// 4. Reject on role=node.
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	nodeCfg := config.DefaultConfig()
	nodeCfg.Role = core.RoleNode
	nodeCfg.DataDir = filepath.Join(tmp, "node-data")
	_ = nodeCfg.Save(nodeCfgPath)
	if err := runNodes(nodeCfgPath, []string{"set-cloud", "edge-eu-1", "--provider", "proxmox", "--instance", "pve1/qemu/100"}); err == nil {
		t.Fatalf("expected nodes set-cloud to be rejected on role=node")
	}

	// 5. Offline PostgreSQL fallback when hub daemon is unreachable.
	cfg.Web.Listen = "127.0.0.1:1"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save offline hub config: %v", err)
	}
	fakeSt := &fakeSetCloudStore{
		nodes: map[string]*core.NodeInfo{
			"edge-offline": {ID: "edge-offline", Name: "edge-offline"},
		},
	}
	origPrimary := setCloudPrimaryTimeout
	origFallback := setCloudFallbackTimeout
	origOpen := setCloudStoreOpenFn
	defer func() {
		setCloudPrimaryTimeout = origPrimary
		setCloudFallbackTimeout = origFallback
		setCloudStoreOpenFn = origOpen
	}()
	setCloudPrimaryTimeout = 200 * time.Millisecond
	setCloudFallbackTimeout = 5 * time.Second
	setCloudStoreOpenFn = func(ctx context.Context, _ string) (setCloudStore, error) {
		if ctx.Err() != nil {
			t.Fatalf("fallback context already canceled: %v", ctx.Err())
		}
		return fakeSt, nil
	}

	if err := runNodes(cfgPath, []string{"set-cloud", "edge-offline", "--provider=proxmox", "--instance=pve1/qemu/202"}); err != nil {
		t.Fatalf("runNodes set-cloud offline fallback failed: %v", err)
	}
	if fakeSt.nodes["edge-offline"].CloudProvider != "proxmox" || fakeSt.nodes["edge-offline"].CloudInstanceID != "pve1/qemu/202" {
		t.Fatalf("offline store node = (%q, %q), want (proxmox, pve1/qemu/202)",
			fakeSt.nodes["edge-offline"].CloudProvider, fakeSt.nodes["edge-offline"].CloudInstanceID)
	}
}

func TestSubcommandHelpExitsZero(t *testing.T) {
	tmpDir := t.TempDir()
	missingCfg := filepath.Join(tmpDir, "must-not-be-created.yaml")

	cases := []struct {
		name      string
		args      []string
		wantUsage string
	}{
		{name: "status_long", args: []string{"-c", missingCfg, "status", "--help"}, wantUsage: "Usage: vigil status"},
		{name: "status_short", args: []string{"-c", missingCfg, "status", "-h"}, wantUsage: "Usage: vigil status"},
		{name: "migrate_long", args: []string{"-c", missingCfg, "migrate", "--help"}, wantUsage: "Usage: vigil migrate"},
		{name: "migrate_short", args: []string{"-c", missingCfg, "migrate", "-h"}, wantUsage: "Usage: vigil migrate"},
		{name: "healthcheck_long", args: []string{"-c", missingCfg, "healthcheck", "--help"}, wantUsage: "Usage: vigil healthcheck"},
		{name: "healthcheck_short", args: []string{"-c", missingCfg, "healthcheck", "-h"}, wantUsage: "Usage: vigil healthcheck"},
		{name: "nodes_long", args: []string{"-c", missingCfg, "nodes", "--help"}, wantUsage: "Usage: vigil nodes"},
		{name: "nodes_short", args: []string{"-c", missingCfg, "nodes", "-h"}, wantUsage: "Usage: vigil nodes"},
		{name: "nodes_repin_long", args: []string{"-c", missingCfg, "nodes", "re-pin", "--help"}, wantUsage: "Usage: vigil nodes re-pin"},
		{name: "nodes_repin_short", args: []string{"-c", missingCfg, "nodes", "re-pin", "-h"}, wantUsage: "Usage: vigil nodes re-pin"},
		{name: "nodes_setcloud_long", args: []string{"-c", missingCfg, "nodes", "set-cloud", "--help"}, wantUsage: "Usage: vigil nodes set-cloud"},
		{name: "nodes_setcloud_short", args: []string{"-c", missingCfg, "nodes", "set-cloud", "-h"}, wantUsage: "Usage: vigil nodes set-cloud"},
		{name: "setup_long", args: []string{"-c", missingCfg, "setup", "--help"}, wantUsage: "Usage: vigil setup"},
		{name: "setup_short", args: []string{"-c", missingCfg, "setup", "-h"}, wantUsage: "Usage: vigil setup"},
		{name: "work_long", args: []string{"-c", missingCfg, "work", "--help"}, wantUsage: "Usage: vigil work"},
		{name: "undo_long", args: []string{"-c", missingCfg, "undo", "--help"}, wantUsage: "Usage: vigil undo"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := captureStdout(t, func() error {
				return run(tc.args)
			})
			if err != nil {
				t.Fatalf("run(%v) returned error: %v (output=%q)", tc.args, err, out)
			}
			if !strings.Contains(out, tc.wantUsage) {
				t.Fatalf("run(%v) output = %q, want substring %q", tc.args, out, tc.wantUsage)
			}
			if _, statErr := os.Stat(missingCfg); statErr == nil {
				t.Fatalf("run(%v) unexpectedly created config file %s", tc.args, missingCfg)
			}
		})
	}

	// Unknown flags must still fail non-zero.
	for _, badArgs := range [][]string{
		{"-c", missingCfg, "status", "--bogus"},
		{"-c", missingCfg, "migrate", "--bogus"},
		{"-c", missingCfg, "healthcheck", "--bogus"},
		{"-c", missingCfg, "nodes", "re-pin", "--bogus"},
		{"-c", missingCfg, "nodes", "set-cloud", "--bogus"},
		{"-c", missingCfg, "setup", "--bogus"},
	} {
		if _, err := captureStdout(t, func() error { return run(badArgs) }); err == nil {
			t.Fatalf("run(%v) expected error for unknown flag, got nil", badArgs)
		}
	}
}

func TestStatusSQLiteDoesNotCreateMissingDBAndReadsExisting(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "data", "vigil.db")
	cfgPath := filepath.Join(tmp, "solo.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "sqlite-status-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 1. Missing SQLite file: vigil status --json must NOT create vigil.db!
	out, err := captureStdout(t, func() error {
		return runStatus(cfgPath, []string{"--json"})
	})
	if err != nil {
		t.Fatalf("runStatus missing sqlite failed: %v", err)
	}
	if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("vigil status created empty SQLite file at %s (statErr=%v)", dbPath, statErr)
	}
	var report statusJSONReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	if report.OpenIncidents != nil {
		t.Fatalf("expected nil OpenIncidents when sqlite DB missing, got %v", *report.OpenIncidents)
	}

	// 2. Seed SQLite DB with an open incident and verify vigil status reads it read-only.
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	now := time.Now().UTC()
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-sq-1",
		NodeID:      "sqlite-status-node",
		Title:       "Test SQLite incident",
		Fingerprint: "fp-sq-1",
		Severity:    core.SeverityWarn,
		Status:      core.IncidentStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	out2, err := captureStdout(t, func() error {
		return runStatus(cfgPath, []string{"--json"})
	})
	if err != nil {
		t.Fatalf("runStatus existing sqlite failed: %v", err)
	}
	var report2 statusJSONReport
	if err := json.Unmarshal([]byte(out2), &report2); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if report2.OpenIncidents == nil || *report2.OpenIncidents != 1 {
		t.Fatalf("expected OpenIncidents=1 from SQLite, got %v", report2.OpenIncidents)
	}
}

func TestDoctorSQLiteAndKeyPermissionsAndMigrateSQLite(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "data", "vigil.db")
	cfgPath := filepath.Join(tmp, "solo.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "sqlite-doc-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 1. vigil migrate --db-driver sqlite --db-path <path> creates & migrates DB.
	migOut, err := captureStdout(t, func() error {
		return runMigrate(cfgPath, []string{"--db-driver", "sqlite", "--db-path", dbPath})
	})
	if err != nil {
		t.Fatalf("runMigrate sqlite failed: %v", err)
	}
	if !strings.Contains(migOut, "SQLite schema up to date") {
		t.Fatalf("unexpected migrate output:\n%s", migOut)
	}

	// 2. Conflicting migrate flags are rejected.
	if err := runMigrate(cfgPath, []string{"--db-path", dbPath, "--db-url", "postgres://u:p@127.0.0.1/v"}); err == nil {
		t.Fatalf("expected error on --db-path + --db-url in migrate")
	}

	// 3. vigil doctor succeeds on SQLite solo config and reports WAL mode.
	docOut, err := captureStdout(t, func() error {
		return runDoctor(cfgPath)
	})
	if err != nil {
		t.Fatalf("runDoctor sqlite failed: %v\n%s", err, docOut)
	}
	if !strings.Contains(docOut, "SQLite reachable") || !strings.Contains(docOut, "WAL mode") {
		t.Fatalf("expected SQLite WAL mode check in doctor output:\n%s", docOut)
	}

	// 4. Loose TLS key (0644) under <DataDir>/tls/*.key MUST fail doctor.
	tlsDir := filepath.Join(cfg.DataDir, "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badKey := filepath.Join(tlsDir, "tls.key")
	if err := os.WriteFile(badKey, []byte("dummy-key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected doctor to fail on 0644 TLS private key")
	}
}

func TestLocalWebAPIClientNoProxyNoRedirectAndFailClosedTLS(t *testing.T) {
	// 1. Unreadable web.tls_cert_path must fail closed BEFORE dialing (never fallback to InsecureSkipVerify).
	hitCount := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := config.DefaultConfig()
	cfg.Web.Listen = strings.TrimPrefix(ts.URL, "https://")
	cfg.Web.TLSCertPath = filepath.Join(t.TempDir(), "missing-cert.pem")

	baseURL, _, cli := localWebAPIClient(cfg, 2*time.Second)
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")
	if _, err := cli.Do(req); err == nil || !strings.Contains(err.Error(), "refusing unverified TLS") {
		t.Fatalf("expected fail-closed TLS error, got: %v", err)
	}
	if hitCount != 0 {
		t.Fatalf("fail-closed client still dialed TLS server (%d hits)!", hitCount)
	}

	// 2. HTTP client disables proxy env vars and refuses redirects.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/leaked", http.StatusFound)
			return
		}
		t.Errorf("client followed redirect to %s!", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirSrv.Close()

	cfgHTTP := config.DefaultConfig()
	cfgHTTP.Web.Listen = strings.TrimPrefix(redirSrv.URL, "http://")
	httpBase, _, httpCli := localWebAPIClient(cfgHTTP, 2*time.Second)
	resp, err := httpCli.Get(httpBase + "/redirect")
	if err != nil {
		t.Fatalf("localWebAPIClient should ignore HTTP_PROXY and not follow redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 ErrUseLastResponse without following redirect, got %d", resp.StatusCode)
	}
}

func TestNodesRePinAllAndSetCloudHardening(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "hub.db")
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Write ephemeral_web_token to verify set-cloud & re-pin read it when web.auth_token is unset.
	if err := os.WriteFile(filepath.Join(dataDir, "ephemeral_web_token"), []byte("eph-tok-abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	shaOld := strings.Repeat("11", 32)
	shaNew := strings.Repeat("22", 32)

	// 1. Seed real SQLite hub DB with 2 nodes (one healthy pinned, one tampered).
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	now := time.Now().UTC()
	for _, n := range []*core.NodeInfo{
		{ID: "node-healthy", Name: "node-healthy", Status: core.NodeStatusOnline, BinarySHA256: shaOld, UpdatedAt: now},
		{ID: "node-tampered", Name: "node-tampered", Status: core.NodeStatusTampered, BinarySHA256: shaOld, UpdatedAt: now},
	} {
		if err := st.UpsertNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()

	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = dataDir
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	cfg.Web.Listen = "127.0.0.1:1" // unreachable -> offline SQLite fallback
	cfg.Hub.NodeCloudBindings = map[string]config.CloudBindingConfig{
		"node-healthy": {Provider: "hetzner", InstanceID: "99999"},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 2. Reject --all combined with node-id.
	if err := runNodesRePin(cfgPath, []string{"node-healthy", "--all", "--sha256", shaNew}); err == nil {
		t.Fatalf("expected error combining --all with node-id")
	}

	// 3. Bulk offline re-pin --all over SQLite stages PendingBinarySHA256 on healthy node and re-pins tampered node.
	if err := runNodesRePin(cfgPath, []string{"--all", "--sha256", shaNew}); err != nil {
		t.Fatalf("runNodesRePin --all offline failed: %v", err)
	}
	stCheck, err := store.OpenSQLiteReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	healthyAfter, err := stCheck.GetNode(ctx, "node-healthy")
	if err != nil {
		t.Fatal(err)
	}
	if healthyAfter.BinarySHA256 != shaOld || healthyAfter.PendingBinarySHA256 != shaNew || healthyAfter.PendingBinaryUntil == nil {
		t.Fatalf("expected PendingBinarySHA256=%s staged on healthy node, got current=%q pending=%q until=%v",
			shaNew, healthyAfter.BinarySHA256, healthyAfter.PendingBinarySHA256, healthyAfter.PendingBinaryUntil)
	}
	tamperedAfter, err := stCheck.GetNode(ctx, "node-tampered")
	if err != nil {
		t.Fatal(err)
	}
	if tamperedAfter.BinarySHA256 != shaNew || tamperedAfter.Status != core.NodeStatusOffline {
		t.Fatalf("expected tampered node directly re-pinned to %s / offline, got %q / %q",
			shaNew, tamperedAfter.BinarySHA256, tamperedAfter.Status)
	}
	_ = stCheck.Close()

	// 4. set-cloud rejects invalid Hetzner/Proxmox instance IDs via ValidateCloudInstanceID.
	if err := runNodesSetCloud(cfgPath, []string{"node-healthy", "--provider", "hetzner", "--instance", "not-a-number"}); err == nil {
		t.Fatalf("expected ValidateCloudInstanceID error for invalid hetzner ID")
	}
	if err := runNodesSetCloud(cfgPath, []string{"node-healthy", "--provider", "proxmox", "--instance", "../bad/100"}); err == nil {
		t.Fatalf("expected ValidateCloudInstanceID error for invalid proxmox ID")
	}

	// 5. set-cloud sends ephemeral_web_token and warns on --clear when static hub.node_cloud_bindings exists.
	var gotAuth string
	var repinHits []string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/nodes":
			_ = json.NewEncoder(w).Encode([]core.NodeInfo{{ID: "node-a"}, {ID: "node-b"}})
		case "/api/nodes/node-a/repin", "/api/nodes/node-b/repin":
			repinHits = append(repinHits, r.URL.Path)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "node": core.NodeInfo{ID: "node-a", PendingBinarySHA256: shaNew, BinarySHA256: shaOld, Status: core.NodeStatusOnline}})
		case "/api/nodes/node-healthy/cloud":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	cfg.Web.Listen = strings.TrimPrefix(apiSrv.URL, "http://")
	cfg.Web.AuthToken = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	clearOut, err := captureStdout(t, func() error {
		return runNodesSetCloud(cfgPath, []string{"node-healthy", "--clear"})
	})
	if err != nil {
		t.Fatalf("set-cloud --clear HTTP failed: %v", err)
	}
	if gotAuth != "Bearer eph-tok-abc" {
		t.Fatalf("expected ephemeral_web_token Bearer header, got %q", gotAuth)
	}
	if !strings.Contains(clearOut, "hub.node_cloud_bindings") {
		t.Fatalf("expected static binding warning on --clear, got:\n%s", clearOut)
	}

	// 6. Bulk re-pin --all over HTTP hits /api/nodes then /api/nodes/{id}/repin for every node.
	if err := runNodesRePin(cfgPath, []string{"--all", "--sha256", shaNew}); err != nil {
		t.Fatalf("runNodesRePin --all HTTP failed: %v", err)
	}
	if len(repinHits) != 2 {
		t.Fatalf("expected 2 per-node repin HTTP calls, got %v", repinHits)
	}
}

func TestChainVerifyAndArchiveChainSQLite(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "chain.db")
	cfgPath := filepath.Join(tmp, "hub.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	nodeID := "witness-node-1"
	if err := st.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID, hub.EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}

	prevHash := ""
	for seq := int64(1); seq <= 3; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   "signal",
			PrevHash:    prevHash,
			PayloadJSON: fmt.Sprintf(`{"seq":%d}`, seq),
			TS:          time.Now().UTC().Add(time.Duration(seq) * time.Second).Truncate(time.Second),
		}
		if err := hub.SignEvent(priv, &ev); err != nil {
			t.Fatalf("SignEvent seq %d: %v", seq, err)
		}
		if err := st.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent seq %d: %v", seq, err)
		}
		prevHash = ev.Hash
	}
	_ = st.Close()

	// 1. vigil chain verify succeeds on valid 3-event Ed25519 hash chain.
	verifyOut, err := captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", nodeID})
	})
	if err != nil {
		t.Fatalf("vigil chain verify failed: %v\n%s", err, verifyOut)
	}
	if !strings.Contains(verifyOut, "verified 3 signed event(s)") {
		t.Fatalf("unexpected chain verify output:\n%s", verifyOut)
	}

	// 2. vigil archive-chain --through-seq 2 writes verified JSONL with 0600 perms and matching SHA-256.
	archivePath := filepath.Join(tmp, "archives", "node1.jsonl")
	archOut, err := captureStdout(t, func() error {
		return runArchiveChain(cfgPath, []string{nodeID, "--through-seq", "2", "--out", archivePath, "--json"})
	})
	if err != nil {
		t.Fatalf("vigil archive-chain failed: %v", err)
	}
	var parsed struct {
		Output string                        `json:"output"`
		Result store.EventChainArchiveResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(archOut), &parsed); err != nil {
		t.Fatalf("decode archive-chain json: %v\n%s", err, archOut)
	}
	if parsed.Result.Count != 2 || parsed.Result.MinSeq != 1 || parsed.Result.MaxSeq != 2 {
		t.Fatalf("unexpected archive result: %+v", parsed.Result)
	}
	rawArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read archive file: %v", err)
	}
	if fi, err := os.Stat(archivePath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("archive file mode = %v (err=%v), want 0600", fi.Mode().Perm(), err)
	}
	sum := sha256.Sum256(rawArchive)
	if hex.EncodeToString(sum[:]) != parsed.Result.SHA256 {
		t.Fatalf("archive file SHA256 mismatch: file=%s result=%s", hex.EncodeToString(sum[:]), parsed.Result.SHA256)
	}
	lines := strings.Split(strings.TrimSpace(string(rawArchive)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines in archive, got %d", len(lines))
	}

	// 3. Mismatched pinned pubkey causes vigil chain verify to FAIL.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID, hub.EncodePublicKey(otherPub)); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()

	if err := runChain(cfgPath, []string{"verify", nodeID}); err == nil {
		t.Fatalf("expected chain verify to fail with wrong pinned pubkey")
	}
}

func TestDeadmanRevertCLIEnforcesAppliedOnly(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	dbPath := filepath.Join(dataDir, "vigil.db")
	snapshotsDir := filepath.Join(dataDir, "snapshots")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a harmless sleep process and SIGSTOP it so freeze_process reverter can SIGCONT it.
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP sleep: %v", err)
	}

	cfgPath := filepath.Join(tmp, "solo.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "dm-node-1"
	cfg.DataDir = dataDir
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// Seed an applied action AND an already-confirmed action in SQLite + snapshots.
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	undoExp := time.Now().UTC().Add(1 * time.Hour)
	childStartTime := readTestProcStartTime(t, cmd.Process.Pid)
	appliedRec := &core.ActionRecord{
		ID:            "act-dm-applied",
		NodeID:        "dm-node-1",
		ActionType:    "freeze_process",
		Target:        fmt.Sprintf("pid:%d", cmd.Process.Pid),
		ParamsJSON:    fmt.Sprintf(`{"pid":%d,"op":"freeze"}`, cmd.Process.Pid),
		SnapshotJSON:  fmt.Sprintf(`{"pid":%d,"op":"freeze","starttime":%d}`, cmd.Process.Pid, childStartTime),
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     time.Now().UTC(),
	}
	confirmedRec := &core.ActionRecord{
		ID:            "act-dm-confirmed",
		NodeID:        "dm-node-1",
		ActionType:    "freeze_process",
		Target:        fmt.Sprintf("pid:%d", cmd.Process.Pid),
		ParamsJSON:    fmt.Sprintf(`{"pid":%d,"op":"freeze"}`, cmd.Process.Pid),
		SnapshotJSON:  fmt.Sprintf(`{"pid":%d,"op":"freeze","starttime":%d}`, cmd.Process.Pid, childStartTime),
		Status:        core.ActionStatusConfirmed,
		UndoExpiresAt: &undoExp,
		CreatedAt:     time.Now().UTC(),
	}
	if err := st.SaveAction(ctx, appliedRec); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAction(ctx, confirmedRec); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. deadman-revert MUST refuse already-confirmed action!
	err = runDeadmanRevert(cfgPath, []string{"act-dm-confirmed"})
	if !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for confirmed action, got: %v", err)
	}

	// 2. deadman-revert succeeds on applied action and marks it auto_reverted.
	if err := runDeadmanRevert(cfgPath, []string{"act-dm-applied"}); err != nil {
		t.Fatalf("runDeadmanRevert applied failed: %v", err)
	}
	st2, err := store.OpenSQLiteReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.GetAction(ctx, "act-dm-applied")
	_ = st2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != core.ActionStatusAutoReverted {
		t.Fatalf("status = %q, want %q", got.Status, core.ActionStatusAutoReverted)
	}

	// 3. parseDeadmanRevertArgs supports --config/-c and --data-dir overrides consistently.
	cPath, dDir, aID, helped, pErr := parseDeadmanRevertArgs("/default/config.yaml", []string{"--config", "/override/c.yaml", "--data-dir", "/override/data", "act-99"}, io.Discard)
	if pErr != nil || helped || cPath != "/override/c.yaml" || dDir != "/override/data" || aID != "act-99" {
		t.Fatalf("parseDeadmanRevertArgs unexpected: cfg=%q dir=%q id=%q helped=%v err=%v", cPath, dDir, aID, helped, pErr)
	}
}

// Keep bytes import used cleanly for future helpers.
var _ = bytes.NewBuffer

func TestV052H5NodeYesSkipsRestartBeforeRepin(t *testing.T) {
	// Put a fake `systemctl` returning active (exit 0) for `is-active --quiet vigil`,
	// while failing if `systemctl restart` were ever attempted!
	binDir := t.TempDir()
	restartMarker := filepath.Join(binDir, "restarted")
	fakeCtl := filepath.Join(binDir, "systemctl")
	script := `#!/bin/sh
if [ "$1" = "is-active" ]; then
  exit 0
fi
if [ "$1" = "restart" ]; then
  touch "` + restartMarker + `"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeCtl, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	target := filepath.Join(binDir, "vigil")
	backup := filepath.Join(binDir, ".vigil.prev.test")
	_ = os.WriteFile(target, []byte("BIN"), 0o755)
	_ = os.WriteFile(backup, []byte("OLD"), 0o755)

	var outBuf, errBuf bytes.Buffer
	if err := finalizePlatformUpdate(
		context.Background(),
		&outBuf,
		&errBuf,
		platformUpdateInfo{role: core.RoleNode, nodeID: "edge-h5"},
		target,
		backup,
		strings.Repeat("a", 64),
		cli.UpdateFlags{Yes: true},
	); err != nil {
		t.Fatalf("finalizePlatformUpdate with -y on node failed: %v", err)
	}
	if _, err := os.Stat(restartMarker); !os.IsNotExist(err) {
		t.Fatal("H5 violation: vigil upd -y on RoleNode MUST NOT auto-restart vigil.service before Hub re-pin")
	}
	if !strings.Contains(errBuf.String(), "skipping vigil.service restart") || !strings.Contains(outBuf.String(), "re-pin edge-h5") {
		t.Fatalf("expected re-pin instructions and restart skip warning; stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}

	// Explicit --auto-restart DOES restart when requested.
	outBuf.Reset()
	errBuf.Reset()
	_ = os.WriteFile(backup, []byte("OLD"), 0o755)
	if err := finalizePlatformUpdate(
		context.Background(),
		&outBuf,
		&errBuf,
		platformUpdateInfo{role: core.RoleNode, nodeID: "edge-h5"},
		target,
		backup,
		strings.Repeat("a", 64),
		cli.UpdateFlags{AutoRestart: true},
	); err != nil {
		t.Fatalf("finalizePlatformUpdate with --auto-restart failed: %v", err)
	}
	if _, err := os.Stat(restartMarker); err != nil {
		t.Fatalf("expected explicit --auto-restart to run systemctl restart: %v", err)
	}
}

func TestNodesUnquarantineLiveHTTPAndOfflineSQLiteFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("live_http_with_auth_and_ephemeral_token", func(t *testing.T) {
		var (
			gotPath   string
			gotMethod string
			gotAuth   string
			nextCode  = http.StatusOK
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotMethod = r.Method
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			if nextCode != http.StatusOK {
				w.WriteHeader(nextCode)
				_, _ = w.Write([]byte(`{"error":"node not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      true,
				"node_id": "msk-node-1",
				"status":  core.NodeStatusOffline,
			})
		}))
		defer srv.Close()

		tmp := t.TempDir()
		dataDir := filepath.Join(tmp, "data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(tmp, "hub.yaml")
		cfg := config.DefaultConfig()
		cfg.Role = core.RoleHub
		cfg.DataDir = dataDir
		cfg.Web.Listen = srv.Listener.Addr().String()
		cfg.Web.AuthToken = "cfg-web-token-123"
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}

		// 1. Live HTTP with web.auth_token.
		out, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-node-1"})
		})
		if err != nil {
			t.Fatalf("vigil nodes unquarantine live HTTP failed: %v\n%s", err, out)
		}
		if gotMethod != http.MethodPost || gotPath != "/api/nodes/msk-node-1/unquarantine" {
			t.Fatalf("unexpected HTTP call: %s %s", gotMethod, gotPath)
		}
		if gotAuth != "Bearer cfg-web-token-123" {
			t.Fatalf("Authorization = %q, want Bearer cfg-web-token-123", gotAuth)
		}
		if !strings.Contains(out, "msk-node-1") || !strings.Contains(out, "unquarantined") || !strings.Contains(out, "offline") {
			t.Fatalf("unexpected CLI output:\n%s", out)
		}

		// 2. Live HTTP falling back to <DataDir>/ephemeral_web_token when web.auth_token is empty.
		cfg.Web.AuthToken = ""
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "ephemeral_web_token"), []byte("eph-unq-tok-789\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gotAuth = ""
		if _, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-node-1"})
		}); err != nil {
			t.Fatalf("vigil nodes unquarantine with ephemeral token failed: %v", err)
		}
		if gotAuth != "Bearer eph-unq-tok-789" {
			t.Fatalf("Authorization = %q, want Bearer eph-unq-tok-789", gotAuth)
		}

		// 3. HTTP 404 returns error directly without silently succeeding.
		nextCode = http.StatusNotFound
		if _, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "unknown-node"})
		}); err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("expected 404 error from live hub API, got: %v", err)
		}
	})

	t.Run("offline_sqlite_fallback", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "hub.db")
		cfgPath := filepath.Join(tmp, "hub.yaml")

		cfg := config.DefaultConfig()
		cfg.Role = core.RoleHub
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.Database.Driver = "sqlite"
		cfg.Database.Path = dbPath
		cfg.Web.Listen = "127.0.0.1:1" // unreachable -> forces direct DB fallback
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}

		st, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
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
		incs := []core.Incident{
			{ID: "i-log", NodeID: "msk-node-1", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-bin", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "binary_sha256:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-bin2", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusResolving, Fingerprint: "binary_sha256_changed:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-id", NodeID: "msk-node-1", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "node_identity_tampered:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-disk", NodeID: "msk-node-1", Source: "survival", Title: "Disk warning", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
		}
		for i := range incs {
			inc := incs[i]
			if err := st.SaveIncident(ctx, &inc); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()

		out, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-node-1"})
		})
		if err != nil {
			t.Fatalf("offline nodes unquarantine failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "unquarantined in SQLite") || !strings.Contains(out, "status=offline") || !strings.Contains(out, "resolved 4 tamper incident(s)") {
			t.Fatalf("unexpected offline unquarantine output:\n%s", out)
		}

		// Verify SQLite state directly.
		st2, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen SQLite: %v", err)
		}
		defer func() { _ = st2.Close() }()

		node, err := st2.GetNode(ctx, "msk-node-1")
		if err != nil {
			t.Fatalf("GetNode: %v", err)
		}
		if node.Status != core.NodeStatusOffline {
			t.Fatalf("node status = %q, want %q", node.Status, core.NodeStatusOffline)
		}
		for _, id := range []string{"i-log", "i-bin", "i-bin2", "i-id"} {
			inc, err := st2.GetIncident(ctx, id)
			if err != nil {
				t.Fatalf("GetIncident(%s): %v", id, err)
			}
			if inc.Status != core.IncidentStatusResolved {
				t.Fatalf("tamper incident %s status = %q, want resolved", id, inc.Status)
			}
		}
		diskInc, err := st2.GetIncident(ctx, "i-disk")
		if err != nil {
			t.Fatalf("GetIncident(i-disk): %v", err)
		}
		if diskInc.Status != core.IncidentStatusOpen {
			t.Fatalf("unrelated disk incident status = %q, want open", diskInc.Status)
		}

		// Unknown node fails cleanly in offline store fallback.
		if _, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "ghost-node"})
		}); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("expected not found error for unknown node, got: %v", err)
		}
	})

	t.Run("help_validation_and_role_guard", func(t *testing.T) {
		tmp := t.TempDir()
		nodeCfgPath := filepath.Join(tmp, "node.yaml")
		nodeCfg := config.DefaultConfig()
		nodeCfg.Role = core.RoleNode
		if err := nodeCfg.Save(nodeCfgPath); err != nil {
			t.Fatal(err)
		}

		helpOut, err := captureStdout(t, func() error {
			return run([]string{"-c", nodeCfgPath, "nodes", "unquarantine", "--help"})
		})
		if err != nil || !strings.Contains(helpOut, "Usage: vigil nodes unquarantine") {
			t.Fatalf("nodes unquarantine --help = (%q, %v)", helpOut, err)
		}

		nodesHelpOut, err := captureStdout(t, func() error {
			return run([]string{"-c", nodeCfgPath, "nodes", "--help"})
		})
		if err != nil || !strings.Contains(nodesHelpOut, "unquarantine <node-id>") {
			t.Fatalf("nodes --help missing unquarantine: (%q, %v)", nodesHelpOut, err)
		}

		for _, bad := range [][]string{
			{"-c", nodeCfgPath, "nodes", "unquarantine"},
			{"-c", nodeCfgPath, "nodes", "unquarantine", "--bogus"},
			{"-c", nodeCfgPath, "nodes", "unquarantine", "n1", "extra"},
			{"-c", nodeCfgPath, "nodes", "unquarantine", "n1"}, // role=node rejected
		} {
			if _, err := captureStdout(t, func() error { return run(bad) }); err == nil {
				t.Fatalf("expected error for %v, got nil", bad)
			}
		}
	})

	t.Run("offline_sqlite_fallback_resolves_muted_and_ignored_tamper_incidents", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "hub-muted.db")
		cfgPath := filepath.Join(tmp, "hub.yaml")

		cfg := config.DefaultConfig()
		cfg.Role = core.RoleHub
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.Database.Driver = "sqlite"
		cfg.Database.Path = dbPath
		cfg.Web.Listen = "127.0.0.1:1" // unreachable -> forces direct DB fallback
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}

		st, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		now := time.Now().UTC()
		if err := st.UpsertNode(ctx, &core.NodeInfo{
			ID:        "msk-muted-1",
			Name:      "msk-muted-1",
			Status:    core.NodeStatusTampered,
			LastSeq:   9001,
			UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		incs := []core.Incident{
			{ID: "im-log", NodeID: "msk-muted-1", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "log_tampering:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-bin", NodeID: "msk-muted-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "binary_sha256:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-bin2", NodeID: "msk-muted-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "binary_sha256_changed:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-id", NodeID: "msk-muted-1", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "node_identity_tampered:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-disk", NodeID: "msk-muted-1", Source: "survival", Title: "Muted disk alert", Severity: core.SeverityWarn, Status: core.IncidentStatusMuted, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
		}
		for i := range incs {
			inc := incs[i]
			if err := st.SaveIncident(ctx, &inc); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()

		out, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-muted-1"})
		})
		if err != nil {
			t.Fatalf("offline nodes unquarantine failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "status=offline") || !strings.Contains(out, "resolved 4 tamper incident(s)") {
			t.Fatalf("unexpected offline unquarantine output:\n%s", out)
		}

		st2, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen SQLite: %v", err)
		}
		defer func() { _ = st2.Close() }()

		for _, id := range []string{"im-log", "im-bin", "im-bin2", "im-id"} {
			inc, err := st2.GetIncident(ctx, id)
			if err != nil {
				t.Fatalf("GetIncident(%s): %v", id, err)
			}
			if inc.Status != core.IncidentStatusResolved {
				t.Fatalf("muted/ignored tamper incident %s status = %q, want resolved", id, inc.Status)
			}
		}
		diskInc, err := st2.GetIncident(ctx, "im-disk")
		if err != nil {
			t.Fatalf("GetIncident(im-disk): %v", err)
		}
		if diskInc.Status != core.IncidentStatusMuted {
			t.Fatalf("unrelated muted disk incident status = %q, want muted", diskInc.Status)
		}
	})
}

// computeLegacyNanoEventHash emulates pre-v0.4.0 signing where nanosecond timestamps
// were hashed directly (before PostgreSQL TIMESTAMPTZ truncated sub-microsecond digits).
func computeLegacyNanoEventHash(prevHash string, seq uint64, nodeID, eventType, payloadJSON string, ts time.Time) string {
	if prevHash == "" {
		prevHash = hub.GenesisHash
	}
	tsStr := ts.UTC().Format(time.RFC3339Nano)
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s|%d|%d:%s|%d:%s|%d:%s|%d:%s",
		len(prevHash), prevHash,
		seq,
		len(nodeID), nodeID,
		len(eventType), eventType,
		len(payloadJSON), payloadJSON,
		len(tsStr), tsStr,
	)
	return hex.EncodeToString(h.Sum(nil))
}

func TestChainVerifySinceSeqLegacyMismatchAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "chain-since.db")
	cfgPath := filepath.Join(tmp, "hub.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	nodeID := "pg-legacy-node"
	if err := st.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID, hub.EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

	// Seq 1 & 2: pre-v0.4.0 legacy rows hashed with non-zero nanoseconds, stored with
	// microsecond-truncated timestamps (simulating PostgreSQL TIMESTAMPTZ round-trip).
	prevHash := hub.GenesisHash
	for seq := int64(1); seq <= 2; seq++ {
		nanoTS := baseTime.Add(time.Duration(seq)*time.Second + 123456789*time.Nanosecond)
		payload := fmt.Sprintf(`{"legacy":true,"seq":%d}`, seq)
		legacyHash := computeLegacyNanoEventHash(prevHash, uint64(seq), nodeID, "signal", payload, nanoTS)
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(legacyHash)))
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   "signal",
			PrevHash:    prevHash,
			Hash:        legacyHash,
			Signature:   sig,
			PayloadJSON: payload,
			TS:          nanoTS.Truncate(time.Microsecond), // Postgres truncates nanoseconds!
		}
		if err := st.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent legacy seq %d: %v", seq, err)
		}
		prevHash = ev.Hash
	}

	// Seq 3..5: valid post-v0.4.0 events chaining cleanly from seq 2's stored hash.
	for seq := int64(3); seq <= 5; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   "signal",
			PrevHash:    prevHash,
			PayloadJSON: fmt.Sprintf(`{"v":"0.4.1","seq":%d}`, seq),
			TS:          baseTime.Add(time.Duration(seq) * time.Second).Truncate(time.Microsecond),
		}
		if err := hub.SignEvent(priv, &ev); err != nil {
			t.Fatalf("SignEvent seq %d: %v", seq, err)
		}
		if err := st.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent seq %d: %v", seq, err)
		}
		prevHash = ev.Hash
	}
	_ = st.Close()

	// 1. Default chain verify fails on seq 1 hash mismatch AND prints concise --since-seq hint.
	_, err = captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", nodeID})
	})
	if err == nil {
		t.Fatalf("expected default chain verify to fail on legacy seq 1 mismatch")
	}
	if !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash mismatch error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "--since-seq 3") {
		t.Fatalf("expected --since-seq 3 hint on legacy mismatch error, got: %v", err)
	}

	// 2. --since-seq 3 (and --since-seq=3) verifies the valid post-v0.4.0 tail (seq 3..5).
	for _, flagArgs := range [][]string{
		{"verify", nodeID, "--since-seq", "3"},
		{"verify", "--since-seq=3", nodeID},
	} {
		out, err := captureStdout(t, func() error {
			return runChain(cfgPath, flagArgs)
		})
		if err != nil {
			t.Fatalf("chain verify %v failed: %v\n%s", flagArgs, err, out)
		}
		if !strings.Contains(out, "verified 3 signed event(s)") || !strings.Contains(out, "seq 3..5") {
			t.Fatalf("unexpected output for %v:\n%s", flagArgs, out)
		}
	}

	// 3. Help and invalid --since-seq flags.
	helpOut, err := captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", "--help"})
	})
	if err != nil || !strings.Contains(helpOut, "--since-seq") {
		t.Fatalf("chain verify --help missing --since-seq: (%q, %v)", helpOut, err)
	}
	for _, bad := range [][]string{
		{"verify", nodeID, "--since-seq"},
		{"verify", nodeID, "--since-seq", "-1"},
		{"verify", nodeID, "--since-seq", "notanint"},
		{"verify", nodeID, "--since-seq=-5"},
	} {
		if _, err := captureStdout(t, func() error { return runChain(cfgPath, bad) }); err == nil {
			t.Fatalf("expected error for invalid args %v, got nil", bad)
		}
	}

	// 4. Appending a tampered payload event in the tail (seq 6) MUST BE REJECTED by --since-seq 3!
	st2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	tampered := core.SignedEvent{
		Seq:         6,
		NodeID:      nodeID,
		EventType:   "signal",
		PrevHash:    prevHash,
		PayloadJSON: `{"v":"0.4.1","seq":6}`,
		TS:          baseTime.Add(6 * time.Second).Truncate(time.Microsecond),
	}
	if err := hub.SignEvent(priv, &tampered); err != nil {
		t.Fatalf("SignEvent seq 6: %v", err)
	}
	tampered.PayloadJSON = `{"tampered":true}` // mutated after signing
	if err := st2.AppendSignedEvent(ctx, &tampered); err != nil {
		t.Fatalf("AppendSignedEvent tampered seq 6: %v", err)
	}

	// 5. Also verify forged Ed25519 signature in the tail is rejected by --since-seq 3.
	_, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogueNode := "pg-rogue-tail"
	if err := st2.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+rogueNode, hub.EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}
	rPrev := hub.GenesisHash
	for seq := int64(1); seq <= 4; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      rogueNode,
			EventType:   "signal",
			PrevHash:    rPrev,
			PayloadJSON: fmt.Sprintf(`{"seq":%d}`, seq),
			TS:          baseTime.Add(time.Duration(seq) * time.Second).Truncate(time.Microsecond),
		}
		signer := priv
		if seq == 4 {
			signer = roguePriv
		}
		if err := hub.SignEvent(signer, &ev); err != nil {
			t.Fatalf("SignEvent rogue seq %d: %v", seq, err)
		}
		if err := st2.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent rogue seq %d: %v", seq, err)
		}
		rPrev = ev.Hash
	}
	_ = st2.Close()

	_, err = captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", nodeID, "--since-seq", "3"})
	})
	if err == nil {
		t.Fatalf("expected --since-seq 3 to REJECT tampered tail at seq 6, got nil")
	}
	if !strings.Contains(err.Error(), "hash mismatch at seq 6") {
		t.Fatalf("expected hash mismatch at seq 6, got: %v", err)
	}
	if strings.Contains(err.Error(), "re-run with --since-seq") {
		t.Fatalf("should not append legacy --since-seq hint when --since-seq > 1 already specified: %v", err)
	}

	_, err = captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", rogueNode, "--since-seq", "3"})
	})
	if err == nil {
		t.Fatalf("expected --since-seq 3 to REJECT rogue signature at seq 4, got nil")
	}
	if !strings.Contains(err.Error(), "invalid ed25519 signature at seq 4") {
		t.Fatalf("expected invalid ed25519 signature at seq 4, got: %v", err)
	}
}
