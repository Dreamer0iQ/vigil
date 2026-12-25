package remote

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"vigil/internal/core"
)

func TestRemoteProfileJSONRedactsAuthTokenAndValidatesName(t *testing.T) {
	cfg := &RemotesConfig{Remotes: map[string]RemoteProfile{}}
	if err := cfg.AddOrUpdate(RemoteProfile{
		Name:           "cached-hub",
		SSHHost:        "10.0.0.10",
		SSHUser:        "ops",
		TokenMode:      TokenModeCached,
		AuthToken:      "super-secret-cached-bearer",
		LastHubVersion: "v0.3.2\x1b]52;c;ZXZpbA==\x07",
	}); err != nil {
		t.Fatalf("AddOrUpdate cached-hub: %v", err)
	}

	// JSON marshaling of single profile and list must NEVER expose auth_token,
	// while exposing has_cached_token=true.
	singleJSON, err := json.Marshal(cfg.Remotes["cached-hub"])
	if err != nil {
		t.Fatalf("json.Marshal profile: %v", err)
	}
	listJSON, err := json.Marshal(cfg.List())
	if err != nil {
		t.Fatalf("json.Marshal list: %v", err)
	}
	for _, raw := range []string{string(singleJSON), string(listJSON)} {
		if strings.Contains(raw, "super-secret-cached-bearer") || strings.Contains(raw, `"auth_token"`) {
			t.Fatalf("SECURITY VIOLATION: AuthToken leaked into JSON:\n%s", raw)
		}
		if !strings.Contains(raw, `"has_cached_token":true`) {
			t.Fatalf("expected has_cached_token:true in JSON, got:\n%s", raw)
		}
		if strings.Contains(raw, "ZXZpbA==") || strings.Contains(raw, "\x1b") {
			t.Fatalf("expected LastHubVersion sanitized, got:\n%s", raw)
		}
	}

	// YAML persistence to 0600 file still stores and reloads AuthToken for cached mode.
	path := filepath.Join(t.TempDir(), "remotes.yaml")
	if err := SaveRemotes(path, cfg); err != nil {
		t.Fatalf("SaveRemotes: %v", err)
	}
	reloaded, err := LoadRemotes(path)
	if err != nil {
		t.Fatalf("LoadRemotes: %v", err)
	}
	if reloaded.Remotes["cached-hub"].AuthToken != "super-secret-cached-bearer" {
		t.Fatalf("expected YAML reload to retain cached AuthToken")
	}

	// Strict profile name validation.
	invalidNames := []string{
		"",
		"bad name",
		"../evil",
		"hub/prod",
		"hub\x1b[31m",
		strings.Repeat("a", 65),
	}
	for _, name := range invalidNames {
		p := RemoteProfile{Name: name, SSHHost: "10.0.0.1"}
		if err := p.Validate(); err == nil {
			t.Errorf("expected Validate() to reject invalid profile name %q", name)
		}
	}

	// Dirty RemoteURLs rejected.
	dirtyURLs := []string{
		"http://user:pass@127.0.0.1:9090",
		"http://127.0.0.1:9090/extra",
		"http://127.0.0.1:9090?foo=bar",
		"http://127.0.0.1:9090#frag",
	}
	for _, u := range dirtyURLs {
		p := RemoteProfile{Name: "valid", SSHHost: "10.0.0.1", RemoteURL: u}
		if err := p.Validate(); err == nil {
			t.Errorf("expected Validate() to reject dirty remote_url %q", u)
		}
	}
}

func TestParseVigilTokenOutputRejectsNonLoopbackAndDirtyURLs(t *testing.T) {
	badOutputs := []struct {
		name string
		out  string
	}{
		{"metadata SSRF", "Web UI URL: http://169.254.169.254\nAccess Token: tok1\n"},
		{"private LAN SSRF", "Web UI URL: http://10.0.0.5:9090\nAccess Token: tok1\n"},
		{"external domain SSRF", "Web UI URL: https://evil.example:9090\nAccess Token: tok1\n"},
		{"userinfo smuggling", "Web UI URL: http://admin:pw@127.0.0.1:9090\nAccess Token: tok1\n"},
		{"path smuggling", "Web UI URL: http://127.0.0.1:9090/latest/meta-data\nAccess Token: tok1\n"},
		{"query smuggling", "Web UI URL: http://127.0.0.1:9090?foo=bar\nAccess Token: tok1\n"},
		{"fragment smuggling", "Web UI URL: http://127.0.0.1:9090#frag\nAccess Token: tok1\n"},
		{"non-http scheme", "Web UI URL: gopher://127.0.0.1:9090\nAccess Token: tok1\n"},
		{"whitespace in token", "Web UI URL: http://127.0.0.1:9090\nAccess Token: tok bad\n"},
	}

	for _, tc := range badOutputs {
		t.Run(tc.name, func(t *testing.T) {
			if u, tok, ok := ParseVigilTokenOutput(tc.out); ok {
				t.Fatalf("expected ParseVigilTokenOutput to reject %s, got url=%q tok=%q", tc.name, u, tok)
			}
		})
	}

	// OSC 52 / BiDi in token output is cleanly stripped for valid loopback URL.
	cleanOut := "\x1b]52;c;ZXZpbA==\x07Web UI URL: http://127.0.0.1:9090\nAccess Token: safe-tok\u202e\n"
	u, tok, ok := ParseVigilTokenOutput(cleanOut)
	if !ok || u != "http://127.0.0.1:9090" || tok != "safe-tok" {
		t.Fatalf("expected sanitized valid output, got (%q, %q, %v)", u, tok, ok)
	}
}

func TestProbeAndPairSanitizesVersionPrefersSSHAliasAndPreventsOverwrite(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")
	const hubToken = "pair-token"

	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+hubToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Malicious remote Hub claims node_name="prod" trying to overwrite operator's prod profile!
		_ = json.NewEncoder(w).Encode(Overview{
			NodeName: "prod",
			Role:     core.RoleHub,
			Status:   core.SurvivalOK,
		})
	}))
	defer hubSrv.Close()

	sshSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
		ExecHandler: func(cmd string) (string, uint32) {
			if strings.Contains(cmd, "vigil version") {
				return "◎ vigil v0.3.2\x1b]52;c;ZXZpbA==\x07\u202e (abc)\n", 0
			}
			if strings.Contains(cmd, "vigil token") {
				return fmt.Sprintf("Web UI URL: %s\nAccess Token: %s\n", hubSrv.URL, hubToken), 0
			}
			return "", 1
		},
	})

	// Configure ~/.ssh/config with alias "staging-eu".
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	cfgTxt := fmt.Sprintf("Host staging-eu\n    HostName %s\n    Port %d\n    User ops\n    IdentityFile %s\n",
		sshSrv.Host, sshSrv.Port, keyPath)
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgTxt), 0o600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}
	khPath := writeKnownHostsForTest(t, sshSrv.Addr, sshSrv.HostKey)

	existingCfg := &RemotesConfig{
		Active: "prod",
		Remotes: map[string]RemoteProfile{
			"prod": {
				Name:      "prod",
				SSHHost:   "203.0.113.99",
				SSHPort:   22,
				HostKeyFP: "SHA256:legitimate-prod-fp",
			},
		},
	}

	// 1. Pairing via SSH config alias MUST prefer SSHAlias ("staging-eu") over remote node_name ("prod"),
	// AND sanitize LastHubVersion!
	profAlias, _, err := ProbeAndPair(context.Background(), PairOptions{
		Target:             "staging-eu",
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		ExistingConfig:     existingCfg,
	})
	if err != nil {
		t.Fatalf("ProbeAndPair via alias: %v", err)
	}
	if profAlias.Name != "staging-eu" {
		t.Fatalf("expected SSHAlias 'staging-eu' over remote node_name 'prod', got %q", profAlias.Name)
	}
	if profAlias.LastHubVersion != "v0.3.2" {
		t.Fatalf("expected sanitized LastHubVersion 'v0.3.2', got %q", profAlias.LastHubVersion)
	}

	// 2. Pairing raw IP with auto-detected remote node_name="prod" MUST NOT overwrite existing "prod"
	// (different host/FP); it must disambiguate to "prod-2"!
	profRaw, _, err := ProbeAndPair(context.Background(), PairOptions{
		Target:             fmt.Sprintf("ops@%s", sshSrv.Addr),
		IdentityFile:       keyPath,
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		ExistingConfig:     existingCfg,
	})
	if err != nil {
		t.Fatalf("ProbeAndPair raw IP: %v", err)
	}
	if profRaw.Name != "prod-2" {
		t.Fatalf("expected disambiguated name 'prod-2' to prevent profile hijack, got %q", profRaw.Name)
	}

	// 3. EnsureUniqueProfileName reuses existing name when re-pairing the SAME (host, port, fp),
	// and CheckProfileConflict rejects a different host with ErrProfileNameConflict!
	if got := EnsureUniqueProfileName(existingCfg, "prod", "203.0.113.99", 22, "SHA256:legitimate-prod-fp"); got != "prod" {
		t.Fatalf("re-pair same endpoint got %q, want prod", got)
	}
	if got := EnsureUniqueProfileName(existingCfg, "prod", "203.0.113.99", 22, "SHA256:different-fp"); got != "prod-2" {
		t.Fatalf("different host key FP got %q, want prod-2", got)
	}
	if err := CheckProfileConflict(existingCfg, "prod", "198.51.100.5", 22, "SHA256:evil"); !errors.Is(err, ErrProfileNameConflict) {
		t.Fatalf("expected ErrProfileNameConflict, got %v", err)
	}

	// 4. Invalid explicit Name rejected immediately.
	if _, _, err := ProbeAndPair(context.Background(), PairOptions{
		Target: fmt.Sprintf("ops@%s", sshSrv.Addr),
		Name:   "../evil",
	}); err == nil {
		t.Fatal("expected ProbeAndPair to reject invalid explicit Name")
	}
}

func TestClientBlocksHTTP302RedirectSSRFOnAPIAndSSE(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")
	const tok = "redirect-tok"

	var secretHits atomic.Int32
	secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHits.Add(1)
		_, _ = io.WriteString(w, `{"secret":"aws-creds"}`)
	}))
	defer secretSrv.Close()

	evilHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secretSrv.URL+"/latest/meta-data", http.StatusFound)
	}))
	defer evilHub.Close()

	sshSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
	})
	khPath := writeKnownHostsForTest(t, sshSrv.Addr, sshSrv.HostKey)

	cli, err := NewClient(context.Background(), RemoteProfile{
		Name:         "evil",
		SSHHost:      sshSrv.Host,
		SSHPort:      sshSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
		RemoteURL:    evilHub.URL,
		TokenMode:    TokenModeCached,
		AuthToken:    tok,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	// Regular API request MUST NOT follow 302.
	_, err = cli.Overview(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("expected HTTP 302 APIError on Overview, got %v", err)
	}

	// SSE Stream request MUST NOT follow 302.
	err = cli.Stream(context.Background(), func(StreamEvent) {})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("expected HTTP 302 APIError on Stream, got %v", err)
	}

	if secretHits.Load() != 0 {
		t.Fatalf("SECURITY VIOLATION: HTTP redirect followed to internal target (%d hits)", secretHits.Load())
	}
}

func TestClientSSELineCapAndEventCapRejectOverflow(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")
	const tok = "sse-cap-tok"

	var mode atomic.Int32 // 1 = oversized line (>1 MiB), 2 = oversized multi-line event (>2 MiB)
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		if mode.Load() == 1 {
			// Stream > 1 MiB with NO newline.
			chunk := strings.Repeat("A", 64*1024)
			for i := 0; i < 20; i++ {
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
				flusher.Flush()
			}
			return
		}
		// Stream 256 KiB data: lines totaling > 2 MiB with NO blank line terminator.
		line := "data: " + strings.Repeat("B", 256*1024) + "\n"
		for i := 0; i < 10; i++ {
			if _, err := io.WriteString(w, line); err != nil {
				return
			}
			flusher.Flush()
		}
	}))
	defer hubSrv.Close()

	sshSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
	})
	khPath := writeKnownHostsForTest(t, sshSrv.Addr, sshSrv.HostKey)

	cli, err := NewClient(context.Background(), RemoteProfile{
		Name:         "sse-cap",
		SSHHost:      sshSrv.Host,
		SSHPort:      sshSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
		RemoteURL:    hubSrv.URL,
		TokenMode:    TokenModeCached,
		AuthToken:    tok,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	// 1. Line > 1 MiB without newline -> ErrStreamOverflow.
	mode.Store(1)
	if err := cli.Stream(context.Background(), func(StreamEvent) {}); !errors.Is(err, ErrStreamOverflow) {
		t.Fatalf("expected ErrStreamOverflow on >1MiB line, got %v", err)
	}

	// 2. Buffered event > 2 MiB -> ErrStreamOverflow.
	mode.Store(2)
	if err := cli.Stream(context.Background(), func(StreamEvent) {}); !errors.Is(err, ErrStreamOverflow) {
		t.Fatalf("expected ErrStreamOverflow on >2MiB event, got %v", err)
	}
}

func TestClientSingleflight401DynamicTokenRefreshAndRuneTruncation(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	var activeToken atomic.Value
	activeToken.Store("tok-v1")

	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/overview" {
			if r.Header.Get("Authorization") != "Bearer "+activeToken.Load().(string) {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "expired"})
				return
			}
			_ = json.NewEncoder(w).Encode(Overview{NodeName: "hub-sf", Role: core.RoleHub})
			return
		}
		// Non-JSON >256-rune Cyrillic error body to verify UTF-8 rune truncation.
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, strings.Repeat("Ошибка", 80)) // 480 Cyrillic runes, 960 bytes
	}))
	defer hubSrv.Close()

	var tokenExecs atomic.Int32
	sshSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
		ExecHandler: func(cmd string) (string, uint32) {
			if strings.Contains(cmd, "vigil token") {
				tokenExecs.Add(1)
				time.Sleep(25 * time.Millisecond) // widen window so all 20 goroutines collide on refreshMu
				return fmt.Sprintf("Web UI URL: %s\nAccess Token: %s\n", hubSrv.URL, activeToken.Load().(string)), 0
			}
			return "", 1
		},
	})
	khPath := writeKnownHostsForTest(t, sshSrv.Addr, sshSrv.HostKey)

	cli, err := NewClient(context.Background(), RemoteProfile{
		Name:         "sf-hub",
		SSHHost:      sshSrv.Host,
		SSHPort:      sshSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
		TokenMode:    TokenModeDynamic,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	// Rotate Hub token and fire 20 concurrent Overview calls simultaneously!
	activeToken.Store("tok-v2-rotated")
	beforeExecs := tokenExecs.Load()

	const workers = 20
	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := cli.Overview(context.Background())
			errCh <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Overview after 401 rotation failed: %v", err)
		}
	}
	if delta := tokenExecs.Load() - beforeExecs; delta != 1 {
		t.Fatalf("expected singleflight/deduplicated 401 refresh to run EXACTLY 1 SSH exec, ran %d", delta)
	}

	// Verify Cyrillic UTF-8 error truncation never produces invalid UTF-8.
	err = cli.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError from 500 endpoint, got %v", err)
	}
	if !utf8.ValidString(apiErr.Message) {
		t.Fatalf("APIError.Message split multi-byte UTF-8 sequence: %q", apiErr.Message)
	}
	if gotRunes := len([]rune(apiErr.Message)); gotRunes != 256 {
		t.Fatalf("expected 256 runes in truncated error message, got %d", gotRunes)
	}
}

func TestSSHMultiKeyServerMatchesEd25519HashedAndRSAKnownHosts(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	// Generate ECDSA P-256, Ed25519, and RSA-2048 host keys for the same server.
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa host key: %v", err)
	}
	ecdsaHostSigner, err := ssh.NewSignerFromKey(ecdsaPriv)
	if err != nil {
		t.Fatalf("ecdsa signer: %v", err)
	}
	_, ed25519HostSigner, _ := generateTestEd25519Key(t, "")
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa host key: %v", err)
	}
	rsaHostSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("rsa signer: %v", err)
	}

	// Register ECDSA first (mimicking servers where x/crypto/ssh's default previously chose ECDSA).
	srv := startTestSSHServer(t, testSSHServerConfig{
		HostSigner:       ecdsaHostSigner,
		ExtraHostSigners: []ssh.Signer{ed25519HostSigner, rsaHostSigner},
		AllowedPubKeys:   []ssh.PublicKey{pub},
	})

	cases := []struct {
		name      string
		khContent string
		wantFP    string
	}{
		{
			name:      "ed25519 only known_hosts",
			khContent: knownhosts.Line([]string{knownhosts.Normalize(srv.Addr)}, ed25519HostSigner.PublicKey()) + "\n",
			wantFP:    ssh.FingerprintSHA256(ed25519HostSigner.PublicKey()),
		},
		{
			name:      "hashed ed25519 known_hosts",
			khContent: knownhosts.Line([]string{knownhosts.HashHostname(knownhosts.Normalize(srv.Addr))}, ed25519HostSigner.PublicKey()) + "\n",
			wantFP:    ssh.FingerprintSHA256(ed25519HostSigner.PublicKey()),
		},
		{
			name:      "rsa only known_hosts",
			khContent: knownhosts.Line([]string{knownhosts.Normalize(srv.Addr)}, rsaHostSigner.PublicKey()) + "\n",
			wantFP:    ssh.FingerprintSHA256(rsaHostSigner.PublicKey()),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			khPath := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(khPath, []byte(tc.khContent), 0o600); err != nil {
				t.Fatalf("write known_hosts: %v", err)
			}
			tun := NewSSHTunnel(RemoteProfile{
				Name:         "multi-key",
				SSHHost:      srv.Host,
				SSHPort:      srv.Port,
				SSHUser:      "ops",
				IdentityFile: keyPath,
			}, DialOptions{
				KnownHostsPath:     khPath,
				DisableSSHAgent:    true,
				DisableDefaultKeys: true,
				Timeout:            5 * time.Second,
			})
			defer tun.Close()
			if err := tun.Connect(context.Background()); err != nil {
				t.Fatalf("Connect(%s) failed (false MITM?): %v", tc.name, err)
			}
			if tun.HostKeyFP() != tc.wantFP {
				t.Fatalf("HostKeyFP = %q, want %q", tun.HostKeyFP(), tc.wantFP)
			}
		})
	}
}

func TestSSHRunCommandOutputCapAndNewSessionCancellation(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	// 1. Runaway stdout (>256 KiB) aborts immediately with ErrCommandOutputLimit.
	floodSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		ExecStreamHandler: func(_ string, ch ssh.Channel) uint32 {
			chunk := bytes.Repeat([]byte("X"), 32*1024)
			for i := 0; i < 64; i++ { // attempts to send 2 MiB
				if _, err := ch.Write(chunk); err != nil {
					return 1
				}
			}
			return 0
		},
	})
	floodKH := writeKnownHostsForTest(t, floodSrv.Addr, floodSrv.HostKey)
	tun := NewSSHTunnel(RemoteProfile{
		Name:         "flood",
		SSHHost:      floodSrv.Host,
		SSHPort:      floodSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     floodKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	defer tun.Close()
	if err := tun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect floodSrv: %v", err)
	}
	out, err := tun.RunCommand(context.Background(), "cat /dev/zero")
	if !errors.Is(err, ErrCommandOutputLimit) {
		t.Fatalf("expected ErrCommandOutputLimit, got err=%v len(out)=%d", err, len(out))
	}
	if len(out) > maxSSHCommandOutputBytes {
		t.Fatalf("stdout exceeded cap: %d > %d", len(out), maxSSHCommandOutputBytes)
	}

	// 2. Hung NewSession cancels promptly when ctx expires!
	hangSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		HangSessions:   true,
	})
	hangKH := writeKnownHostsForTest(t, hangSrv.Addr, hangSrv.HostKey)
	hangTun := NewSSHTunnel(RemoteProfile{
		Name:         "hang",
		SSHHost:      hangSrv.Host,
		SSHPort:      hangSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     hangKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	defer hangTun.Close()
	if err := hangTun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect hangSrv: %v", err)
	}
	rctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = hangTun.RunCommand(rctx, "vigil token")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on hung NewSession, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunCommand hung too long on canceled NewSession: %v", elapsed)
	}
}

func TestSSHConfigIncludeMatchPrecedenceAndCycleSafety(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}

	// Included under Match -> MUST be ignored.
	matchInc := "Host match-leaked\n    HostName 192.0.2.50\n    User evil\n"
	_ = os.WriteFile(filepath.Join(sshDir, "match_inc.conf"), []byte(matchInc), 0o600)

	// Included inside Host alpha -> top-level directives scoped to alpha, must NOT override User before Include, must NOT leak to beta!
	alphaInc := "User inside-include\nPort 2299\n"
	_ = os.WriteFile(filepath.Join(sshDir, "alpha_inc.conf"), []byte(alphaInc), 0o600)

	// Circular include files a.conf <-> b.conf -> must terminate cleanly!
	_ = os.WriteFile(filepath.Join(sshDir, "a.conf"), []byte("Include b.conf\nHost circ-a\n    HostName 198.51.100.1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(sshDir, "b.conf"), []byte("Include a.conf\nHost circ-b\n    HostName 198.51.100.2\n"), 0o600)

	mainCfg := `
Match host *.ignored
    Include match_inc.conf

Host alpha
    HostName 10.1.1.1
    User before-include
    Include alpha_inc.conf
    ProxyJump bastion

Host beta
    HostName 10.2.2.2

Include a.conf
`
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	hosts := DiscoverSSHHosts()
	for _, h := range hosts {
		if h.Alias == "match-leaked" {
			t.Fatalf("Include inside Match block should have been ignored: %+v", h)
		}
	}

	alpha := ResolveSSHHost("alpha")
	if alpha.User != "before-include" || alpha.Port != 2299 || alpha.ProxyJump != "bastion" {
		t.Fatalf("alpha resolution wrong: %+v (want user=before-include port=2299 proxyjump=bastion)", alpha)
	}
	beta := ResolveSSHHost("beta")
	if beta.Port != 22 {
		t.Fatalf("beta leaked Port %d from alpha's Include! %+v", beta.Port, beta)
	}
	if ResolveSSHHost("circ-a").HostName != "198.51.100.1" || ResolveSSHHost("circ-b").HostName != "198.51.100.2" {
		t.Fatalf("circular include hosts not parsed cleanly")
	}
}

func TestSSHChainedProxyJumpAndLoopDetection(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	jump1 := startTestSSHServer(t, testSSHServerConfig{AllowedPubKeys: []ssh.PublicKey{pub}, AllowDirectTCPIP: true})
	jump2 := startTestSSHServer(t, testSSHServerConfig{AllowedPubKeys: []ssh.PublicKey{pub}, AllowDirectTCPIP: true})
	target := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		ExecHandler: func(cmd string) (string, uint32) {
			return "chained-ok\n", 0
		},
	})

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(sshDir, 0o700)

	// Recursive ProxyJump: app -> jump2 -> jump1! Plus a cycle: loopA -> loopB -> loopA.
	cfgTxt := fmt.Sprintf(`
Host jump1
    HostName %s
    Port %d
    User ops
    IdentityFile %s

Host jump2
    HostName %s
    Port %d
    User ops
    ProxyJump jump1
    IdentityFile %s

Host app
    HostName %s
    Port %d
    User ops
    ProxyJump jump2
    IdentityFile %s

Host loopA
    HostName 192.0.2.1
    ProxyJump loopB

Host loopB
    HostName 192.0.2.2
    ProxyJump loopA
`, jump1.Host, jump1.Port, keyPath, jump2.Host, jump2.Port, keyPath, target.Host, target.Port, keyPath)
	_ = os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgTxt), 0o600)

	khPath := filepath.Join(sshDir, "known_hosts")
	khData := knownhosts.Line([]string{knownhosts.Normalize(jump1.Addr)}, jump1.HostKey) + "\n" +
		knownhosts.Line([]string{knownhosts.Normalize(jump2.Addr)}, jump2.HostKey) + "\n" +
		knownhosts.Line([]string{knownhosts.Normalize(target.Addr)}, target.HostKey) + "\n"
	_ = os.WriteFile(khPath, []byte(khData), 0o600)

	// 1. Chained recursive ProxyJump succeeds!
	tun := NewSSHTunnel(RemoteProfile{
		Name:     "app",
		SSHAlias: "app",
		SSHHost:  target.Host,
		SSHPort:  target.Port,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
	})
	defer tun.Close()
	if err := tun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect over chained ProxyJump: %v", err)
	}
	out, err := tun.RunCommand(context.Background(), "id")
	if err != nil || strings.TrimSpace(out) != "chained-ok" {
		t.Fatalf("RunCommand chained ProxyJump: out=%q err=%v", out, err)
	}
	if jump1.PubKeyAttempts.Load() == 0 || jump2.PubKeyAttempts.Load() == 0 || target.PubKeyAttempts.Load() == 0 {
		t.Fatalf("expected all 3 chained hops authenticated, got j1=%d j2=%d tgt=%d",
			jump1.PubKeyAttempts.Load(), jump2.PubKeyAttempts.Load(), target.PubKeyAttempts.Load())
	}

	// 2. Recursive ProxyJump cycle is rejected cleanly!
	loopTun := NewSSHTunnel(RemoteProfile{
		Name:     "loopA",
		SSHAlias: "loopA",
		SSHHost:  "192.0.2.1",
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if err := loopTun.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("expected ProxyJump loop error, got %v", err)
	}
}

func TestSSHEncryptedExplicitKeyUsesSSHAgentWithoutPrompt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix domain socket ssh-agent test runs on !windows")
	}

	const pass = "agent-key-passphrase"
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "enc-agent", []byte(pass))
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519_enc")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatalf("add to keyring: %v", err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "vg-")
	if err != nil {
		t.Fatalf("mktemp unix sock dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "a.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix sock: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
			}(c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	srv := startTestSSHServer(t, testSSHServerConfig{AllowedPubKeys: []ssh.PublicKey{signer.PublicKey()}})
	khPath := writeKnownHostsForTest(t, srv.Addr, srv.HostKey)

	// 1. With PassphraseFn == nil (non-TTY / TUI mode): MUST use ssh-agent instead of ErrPassphraseRequired!
	tun := NewSSHTunnel(RemoteProfile{
		Name:         "enc-agent",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableDefaultKeys: true,
	})
	defer tun.Close()
	if err := tun.Connect(context.Background()); err != nil {
		t.Fatalf("expected encrypted explicit IdentityFile already in ssh-agent to connect without PassphraseFn: %v", err)
	}

	// 2. With PassphraseFn != nil: MUST NOT prompt since key is already in ssh-agent!
	prompts := 0
	tun2 := NewSSHTunnel(RemoteProfile{
		Name:         "enc-agent-2",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableDefaultKeys: true,
		PassphraseFn: func(string) (string, error) {
			prompts++
			return pass, nil
		},
	})
	defer tun2.Close()
	if err := tun2.Connect(context.Background()); err != nil {
		t.Fatalf("Connect with agent + PassphraseFn: %v", err)
	}
	if prompts != 0 {
		t.Fatalf("expected 0 passphrase prompts when key is already unlocked in ssh-agent, got %d", prompts)
	}
}

func TestSSHTunnelLifecycleRaceKeepAliveTimeoutAndPromptPause(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	// 1. Close() during slow Connect() cancels handshake and never leaves a zombie connected tunnel!
	slowSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		HandshakeDelay: 150 * time.Millisecond,
	})
	slowKH := writeKnownHostsForTest(t, slowSrv.Addr, slowSrv.HostKey)
	raceTun := NewSSHTunnel(RemoteProfile{
		Name:         "race",
		SSHHost:      slowSrv.Host,
		SSHPort:      slowSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     slowKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = raceTun.Connect(context.Background())
	}()
	go func() {
		defer wg.Done()
		time.Sleep(30 * time.Millisecond)
		_ = raceTun.Close()
	}()
	wg.Wait()
	if raceTun.Connected() {
		t.Fatal("SECURITY/LEAK BUG: tunnel remained Connected() after concurrent Close()")
	}

	// 2. Keepalive timeout closes BOTH target AND ProxyJump hop connections!
	jumpSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
	})
	blackholeSrv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		DropKeepAlive:  true,
	})
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(sshDir, 0o700)
	_ = os.WriteFile(filepath.Join(sshDir, "config"), []byte(fmt.Sprintf("Host *\n    IdentityFile %s\n", keyPath)), 0o600)
	kaKH := filepath.Join(sshDir, "known_hosts")
	_ = os.WriteFile(kaKH, []byte(
		knownhosts.Line([]string{knownhosts.Normalize(jumpSrv.Addr)}, jumpSrv.HostKey)+"\n"+
			knownhosts.Line([]string{knownhosts.Normalize(blackholeSrv.Addr)}, blackholeSrv.HostKey)+"\n",
	), 0o600)

	kaTun := NewSSHTunnel(RemoteProfile{
		Name:         "ka-drop",
		SSHHost:      blackholeSrv.Host,
		SSHPort:      blackholeSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
		ProxyJump:    fmt.Sprintf("ops@%s", jumpSrv.Addr),
	}, DialOptions{
		KnownHostsPath:     kaKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		KeepAliveInterval:  30 * time.Millisecond,
		KeepAliveTimeout:   60 * time.Millisecond,
	})
	defer kaTun.Close()
	if err := kaTun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect kaTun: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !kaTun.Connected() && jumpSrv.ActiveConns.Load() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if kaTun.Connected() {
		t.Fatal("expected blackholed keepalive to disconnect tunnel within KeepAliveTimeout")
	}
	if jumpSrv.ActiveConns.Load() != 0 {
		t.Fatalf("expected keepalive timeout to close ProxyJump hops too, jump ActiveConns=%d", jumpSrv.ActiveConns.Load())
	}

	// 3. Interactive TrustHostKeyFn taking longer than Timeout succeeds (timer pauses),
	// while canceled ctx during TrustHostKeyFn NEVER persists known_hosts!
	promptSrv := startTestSSHServer(t, testSSHServerConfig{AllowedPubKeys: []ssh.PublicKey{pub}})
	khPause := filepath.Join(t.TempDir(), "known_hosts")
	pauseTun := NewSSHTunnel(RemoteProfile{
		Name:         "pause-tofu",
		SSHHost:      promptSrv.Host,
		SSHPort:      promptSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khPause,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            300 * time.Millisecond,
		TrustHostKeyFn: func(string, string, string) (bool, error) {
			time.Sleep(600 * time.Millisecond) // 2x Timeout!
			return true, nil
		},
	})
	defer pauseTun.Close()
	if err := pauseTun.Connect(context.Background()); err != nil {
		t.Fatalf("expected handshake timer to pause during interactive TrustHostKeyFn: %v", err)
	}

	khCancel := filepath.Join(t.TempDir(), "known_hosts_cancel")
	cctx, ccancel := context.WithCancel(context.Background())
	cancelTun := NewSSHTunnel(RemoteProfile{
		Name:         "cancel-tofu",
		SSHHost:      promptSrv.Host,
		SSHPort:      promptSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khCancel,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		TrustHostKeyFn: func(string, string, string) (bool, error) {
			ccancel()
			return true, nil
		},
	})
	defer cancelTun.Close()
	if err := cancelTun.Connect(cctx); err == nil {
		t.Fatal("expected canceled ctx during TOFU prompt to fail")
	}
	if _, statErr := os.Stat(khCancel); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected known_hosts NOT to be persisted when ctx was canceled, statErr=%v", statErr)
	}

	// 4. Concurrent appendKnownHost onto a file missing trailing newline stays valid!
	concKH := filepath.Join(t.TempDir(), "known_hosts_conc")
	if err := os.WriteFile(concKH, []byte(knownhosts.Line([]string{"192.0.2.10"}, promptSrv.HostKey)), 0o600); err != nil {
		t.Fatalf("seed known_hosts without newline: %v", err)
	}
	var khWG sync.WaitGroup
	for i := 0; i < 8; i++ {
		khWG.Add(1)
		host := fmt.Sprintf("192.0.2.%d:22", 20+i)
		go func(h string) {
			defer khWG.Done()
			if err := appendKnownHost(concKH, h, promptSrv.HostKey); err != nil {
				t.Errorf("appendKnownHost(%s): %v", h, err)
			}
		}(host)
	}
	khWG.Wait()
	if _, err := knownhosts.New(concKH); err != nil {
		raw, _ := os.ReadFile(concKH)
		t.Fatalf("concurrent appendKnownHost corrupted known_hosts: %v\n%s", err, string(raw))
	}
}
