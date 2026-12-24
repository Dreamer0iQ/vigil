package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"vigil/internal/core"
	"vigil/internal/remote"
)

func TestExtractGlobalFlagsEdgeCases(t *testing.T) {
	// 1. ask prompt containing -H and -c flags must NOT be stolen or rejected.
	cases := []struct {
		name     string
		args     []string
		wantCfg  string
		wantHub  string
		wantRest []string
	}{
		{
			name:     "ask_curl_dash_H",
			args:     []string{"ask", "why", "did", "curl", "-H", "Host: foo", "fail?"},
			wantRest: []string{"ask", "why", "did", "curl", "-H", "Host: foo", "fail?"},
		},
		{
			name:     "ask_bash_dash_c",
			args:     []string{"ask", "why", "did", "bash", "-c", "echo hi", "spike?"},
			wantRest: []string{"ask", "why", "did", "bash", "-c", "echo hi", "spike?"},
		},
		{
			name:     "ask_grep_dash_c_dash_i",
			args:     []string{"ask", "why", "did", "grep", "-c", "-i", "err", "fail?"},
			wantRest: []string{"ask", "why", "did", "grep", "-c", "-i", "err", "fail?"},
		},
		{
			name:     "ask_with_leading_hub_and_node",
			args:     []string{"-H", "prod", "ask", "--node", "edge-1", "why", "did", "curl", "-H", "X-Test: 1", "fail?"},
			wantHub:  "prod",
			wantRest: []string{"ask", "--node", "edge-1", "why", "did", "curl", "-H", "X-Test: 1", "fail?"},
		},
		{
			name:     "setup_preceded_by_hub_url",
			args:     []string{"--hub", "wss://hub.example.com:8443", "setup", "--token", "abc"},
			wantRest: []string{"setup", "--hub", "wss://hub.example.com:8443", "--token", "abc"},
		},
		{
			name:     "double_dash_stops_global_extraction",
			args:     []string{"ask", "--", "-H", "not-a-hub", "-c", "not-a-cfg"},
			wantRest: []string{"ask", "--", "-H", "not-a-hub", "-c", "not-a-cfg"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, hubFlag, _, _, rest, err := extractGlobalFlags(tc.args)
			if err != nil {
				t.Fatalf("extractGlobalFlags(%v) unexpected error: %v", tc.args, err)
			}
			if cfg != tc.wantCfg || hubFlag != tc.wantHub || !reflect.DeepEqual(rest, tc.wantRest) {
				t.Fatalf("got (cfg=%q, hub=%q, rest=%v), want (cfg=%q, hub=%q, rest=%v)",
					cfg, hubFlag, rest, tc.wantCfg, tc.wantHub, tc.wantRest)
			}
		})
	}
}

func TestTruncateUTF8MultiByteSafe(t *testing.T) {
	cyrillic := "Критическая ошибка безопасности на сервере"
	got := truncate(cyrillic, 12)
	if !utf8.ValidString(got) {
		t.Fatalf("truncate produced invalid UTF-8: %q", got)
	}
	if len([]rune(got)) != 12 || !strings.HasSuffix(got, "...") {
		t.Fatalf("truncate Cyrillic = %q (runes=%d), want 12 runes ending in ...", got, len([]rune(got)))
	}
}

func TestRunTUIRejectsNonTTYBeforeDialing(t *testing.T) {
	origTTY := isInteractiveTTYFn
	isInteractiveTTYFn = func() bool { return false }
	defer func() { isInteractiveTTYFn = origTTY }()

	// Point to an invalid remotes path so if runTUI tried to load remotes or dial SSH,
	// we'd get a different error.
	t.Setenv(remote.EnvRemotesPath, filepath.Join(t.TempDir(), "remotes.yaml"))

	err := runTUI("nonexistent-hub", nil)
	if err == nil || !strings.Contains(err.Error(), "interactive terminal (TTY)") {
		t.Fatalf("expected non-TTY rejection before dialing, got: %v", err)
	}
}

func TestRemoteCLISanitizesANSIAndCleanJSONAlwaysEmits(t *testing.T) {
	// Spin up an adversarial mock Hub injecting OSC-52 / CSI ANSI sequences in every field
	// and returning a clean (non-resolvable) disk hygiene report.
	const escPayload = "\x1b]52;c;cHduZWQ=\x07\x1b[31mEVIL\x1b[0m"
	var streamStatus atomic.Int32
	streamStatus.Store(http.StatusInternalServerError)

	var streamCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_name": "hub-" + escPayload,
			"role":      "hub",
			"status":    "ok",
			"version":   "v1.0" + escPayload,
			"survival":  map[string]any{"cpu_pct": 5.0},
		})
	})
	mux.HandleFunc("GET /api/nodes", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": "edge-1", "name": "edge-" + escPayload, "status": "online", "remote_addr": "10.0.0.2" + escPayload},
		})
	})
	mux.HandleFunc("GET /api/incidents", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]core.Incident{
			{ID: "inc-ansi", NodeID: "edge-1", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Title: "Alert " + escPayload},
		})
	})
	mux.HandleFunc("POST /api/clean", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"incident": core.Incident{
				ID:         "inc-clean-noop",
				NodeID:     "edge-1",
				Summary:    "Disk clean " + escPayload,
				CanResolve: false,
			},
		})
	})
	mux.HandleFunc("POST /api/ask", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"node_id": "edge-1",
			"answer":  "Answer " + escPayload,
		})
	})
	mux.HandleFunc("GET /api/stream", func(w http.ResponseWriter, r *http.Request) {
		n := streamCount.Add(1)
		code := int(streamStatus.Load())
		if code != http.StatusOK {
			http.Error(w, "stream unavailable", code)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		if n == 2 {
			// Emit a real event on stream #2, then drop connection to exercise reconnect!
			fmt.Fprintf(w, "event: incident.created\ndata: {\"type\":\"incident.created\",\"node_id\":\"edge-1\",\"incident_id\":\"inc-after-ready\"}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		fmt.Fprintf(w, "event: incident.updated\ndata: {\"type\":\"incident.updated\",\"node_id\":\"edge-1\",\"incident_id\":\"inc-reconnected\"}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	})

	apiSrv := httptest.NewServer(mux)
	defer apiSrv.Close()
	defer apiSrv.CloseClientConnections()

	// Start minimal SSH server forwarding direct-tcpip to apiSrv.
	sshSrv := startCustomMockSSHHub(t, apiSrv.URL, "tok-ansi")

	remotesPath := filepath.Join(t.TempDir(), "remotes.yaml")
	t.Setenv(remote.EnvRemotesPath, remotesPath)
	t.Setenv("NO_COLOR", "1")

	origDialOpts := defaultRemoteDialOpts
	origTTY := isInteractiveTTYFn
	defaultRemoteDialOpts = func() remote.DialOptions {
		return remote.DialOptions{
			KnownHostsPath:     sshSrv.knownHosts,
			DisableSSHAgent:    true,
			DisableDefaultKeys: true,
			Timeout:            5 * time.Second,
			KeepAliveInterval:  -1,
		}
	}
	isInteractiveTTYFn = func() bool { return false }
	defer func() {
		defaultRemoteDialOpts = origDialOpts
		isInteractiveTTYFn = origTTY
	}()

	// 1. Pair via connect and verify NO raw ESC escapes leak to stdout.
	target := fmt.Sprintf("ops@%s:%d", sshSrv.host, sshSrv.port)
	connectOut, err := captureStdout(t, func() error {
		return run([]string{"connect", target, "-i", sshSrv.keyPath, "--accept-new-hostkey", "--name", "hub-clean"})
	})
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	if strings.ContainsRune(connectOut, '\x1b') {
		t.Fatalf("raw ESC sequence leaked in connect output: %q", connectOut)
	}

	// 2. Verify incidents, status, ask strip ESC sequences completely.
	for _, cmd := range [][]string{
		{"-H", "hub-clean", "status"},
		{"-H", "hub-clean", "incidents"},
		{"-H", "hub-clean", "ask", "check", "health"},
	} {
		out, err := captureStdout(t, func() error { return run(cmd) })
		if err != nil {
			t.Fatalf("run(%v) failed: %v", cmd, err)
		}
		if strings.ContainsRune(out, '\x1b') {
			t.Fatalf("raw ESC leaked in run(%v): %q", cmd, out)
		}
	}

	// 3. clean --json --yes MUST emit valid JSON even when !CanResolve (nothing to clean).
	cleanJSON, err := captureStdout(t, func() error {
		return run([]string{"-H", "hub-clean", "clean", "--json", "--yes"})
	})
	if err != nil {
		t.Fatalf("clean --json --yes failed: %v", err)
	}
	var parsedClean map[string]any
	if err := json.Unmarshal([]byte(cleanJSON), &parsedClean); err != nil {
		t.Fatalf("clean --json --yes did not emit valid JSON: %v\nraw: %q", err, cleanJSON)
	}
	if parsedClean["executed"] != false {
		t.Fatalf("expected executed=false in clean --json --yes output, got: %+v", parsedClean)
	}

	// 4. Profile conflict check: pairing a DIFFERENT host with explicit --name hub-clean MUST fail!
	sshSrv2 := startCustomMockSSHHub(t, apiSrv.URL, "tok-ansi-2")
	target2 := fmt.Sprintf("ops@%s:%d", sshSrv2.host, sshSrv2.port)
	origDial := defaultRemoteDialOpts
	defaultRemoteDialOpts = func() remote.DialOptions {
		return remote.DialOptions{
			KnownHostsPath:     sshSrv2.knownHosts,
			DisableSSHAgent:    true,
			DisableDefaultKeys: true,
			Timeout:            5 * time.Second,
			KeepAliveInterval:  -1,
		}
	}
	err = run([]string{"connect", target2, "-i", sshSrv2.keyPath, "--accept-new-hostkey", "--name", "hub-clean"})
	if !errors.Is(err, remote.ErrProfileNameConflict) {
		t.Fatalf("expected ErrProfileNameConflict when explicit --name collides with different host, got: %v", err)
	}
	defaultRemoteDialOpts = origDial

	// 5. Subscribe fails closed (NO false LIVE) when /api/stream returns HTTP 500!
	mgr := newRemoteHubManager(remotesPath, defaultRemoteDialOpts())
	defer func() { _ = mgr.Close() }()
	backend, err := mgr.SwitchHub(context.Background(), "hub-clean")
	if err != nil {
		t.Fatalf("SwitchHub: %v", err)
	}
	rb := backend.(*remoteBackend)
	if _, err := rb.Subscribe(context.Background()); err == nil {
		t.Fatalf("expected Subscribe to return error on HTTP 500 (preventing false LIVE)")
	}

	// 6. Subscribe succeeds on HTTP 200 + ready, forwards real events, and reconnects after tunnel/stream drop!
	origBackoff := remoteStreamInitialBackoff
	remoteStreamInitialBackoff = 25 * time.Millisecond
	defer func() { remoteStreamInitialBackoff = origBackoff }()

	streamStatus.Store(http.StatusOK)
	subCtx, subCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer subCancel()

	ch, err := rb.Subscribe(subCtx)
	if err != nil {
		t.Fatalf("Subscribe on HTTP 200 failed: %v", err)
	}

	// First real event (ready frame is not forwarded as an incident update).
	select {
	case ev := <-ch:
		if ev.IncidentID != "inc-after-ready" {
			t.Fatalf("first event = %+v, want inc-after-ready", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first SSE event")
	}

	// Force-close active SSH server connection to trigger tunnel drop + Client.Reconnect!
	sshSrv.dropActiveConns()

	select {
	case ev := <-ch:
		if ev.IncidentID != "inc-reconnected" {
			t.Fatalf("reconnected event = %+v, want inc-reconnected", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SSE event after SSH tunnel drop & Reconnect")
	}
	subCancel()
	for range ch {
	}
}

type customMockSSHHub struct {
	host       string
	port       int
	keyPath    string
	knownHosts string
	mu         sync.Mutex
	conns      []net.Conn
}

func (m *customMockSSHHub) dropActiveConns() {
	m.mu.Lock()
	conns := append([]net.Conn(nil), m.conns...)
	m.conns = nil
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func startCustomMockSSHHub(t *testing.T, apiURL, token string) *customMockSSHHub {
	t.Helper()
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientBlock, err := ssh.MarshalPrivateKey(clientPriv, "test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(clientBlock), 0o600); err != nil {
		t.Fatal(err)
	}

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if string(pub.Marshal()) == string(clientSigner.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	m := &customMockSSHHub{
		host:       host,
		port:       port,
		keyPath:    keyPath,
		knownHosts: filepath.Join(dir, "known_hosts"),
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.conns = append(m.conns, conn)
			m.mu.Unlock()
			go serveCustomSSHConn(conn, srvCfg, apiURL, token)
		}
	}()
	return m
}

func serveCustomSSHConn(conn net.Conn, cfg *ssh.ServerConfig, apiURL, token string) {
	defer conn.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
				defer ch.Close()
				for req := range reqs {
					if req.Type != "exec" || len(req.Payload) < 4 {
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
						continue
					}
					cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
					cmd := ""
					if int(4+cmdLen) <= len(req.Payload) {
						cmd = string(req.Payload[4 : 4+cmdLen])
					}
					_ = req.Reply(true, nil)
					out := ""
					switch {
					case strings.Contains(cmd, "version"):
						out = "◎ vigil v1.0.0 (abc, 2026-12-24)\n"
					case strings.Contains(cmd, "token"):
						out = fmt.Sprintf("Web UI URL: %s\nAccess Token: %s\n", apiURL, token)
					}
					_, _ = io.WriteString(ch, out)
					var status [4]byte
					_, _ = ch.SendRequest("exit-status", false, status[:])
					return
				}
			}(ch, requests)
		case "direct-tcpip":
			var d struct {
				DestAddr string
				DestPort uint32
				OrigAddr string
				OrigPort uint32
			}
			if err := ssh.Unmarshal(newChan.ExtraData(), &d); err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, "bad payload")
				continue
			}
			targetConn, err := net.DialTimeout("tcp", net.JoinHostPort(d.DestAddr, strconv.Itoa(int(d.DestPort))), 5*time.Second)
			if err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, requests, err := newChan.Accept()
			if err != nil {
				_ = targetConn.Close()
				continue
			}
			go ssh.DiscardRequests(requests)
			go func() {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(targetConn, ch)
					if tc, ok := targetConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(ch, targetConn)
					_ = ch.CloseWrite()
				}()
				wg.Wait()
				_ = targetConn.Close()
				_ = ch.Close()
			}()
		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}
