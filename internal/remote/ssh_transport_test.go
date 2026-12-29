package remote

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func writeKnownHostsForTest(t *testing.T, addr string, pub ssh.PublicKey) string {
	t.Helper()
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, pub) + "\n"
	if err := os.WriteFile(khPath, []byte(line), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	return khPath
}

func TestSSHTunnelKeyOnlyAuthSuccessAndRejectsPasswordOnlyServer(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	// 1. Key-only server accepts our public key.
	srv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
		ExecHandler: func(cmd string) (string, uint32) {
			if cmd == "echo ok" {
				return "ok\n", 0
			}
			return "", 1
		},
	})
	khPath := writeKnownHostsForTest(t, srv.Addr, srv.HostKey)

	tun := NewSSHTunnel(RemoteProfile{
		Name:         "test",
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

	ctx := context.Background()
	if err := tun.Connect(ctx); err != nil {
		t.Fatalf("Connect key-only server: %v", err)
	}
	if !tun.Connected() {
		t.Fatal("expected tunnel to be connected")
	}
	if tun.HostKeyFP() != srv.HostKeyFP {
		t.Fatalf("HostKeyFP() = %q, want %q", tun.HostKeyFP(), srv.HostKeyFP)
	}
	out, err := tun.RunCommand(ctx, "echo ok")
	if err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if strings.TrimSpace(out) != "ok" {
		t.Fatalf("RunCommand output = %q, want ok", out)
	}
	if srv.PasswordAttempts.Load() != 0 {
		t.Fatalf("expected 0 password auth attempts, got %d", srv.PasswordAttempts.Load())
	}
	if srv.PubKeyAttempts.Load() == 0 {
		t.Fatal("expected public-key auth attempt")
	}

	// Reconnect works cleanly.
	if err := tun.Reconnect(ctx); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if !tun.Connected() {
		t.Fatal("expected connected after Reconnect")
	}
	if err := tun.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if tun.Connected() {
		t.Fatal("expected disconnected after Close")
	}

	// 2. Password-only server MUST be rejected and NEVER receive a password auth attempt.
	pwSrv := startTestSSHServer(t, testSSHServerConfig{
		PasswordOnly:     true,
		AcceptedPassword: "secret-password",
	})
	pwKH := writeKnownHostsForTest(t, pwSrv.Addr, pwSrv.HostKey)

	pwTun := NewSSHTunnel(RemoteProfile{
		Name:         "pw-only",
		SSHHost:      pwSrv.Host,
		SSHPort:      pwSrv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     pwKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
	})
	defer pwTun.Close()

	if err := pwTun.Connect(ctx); err == nil {
		t.Fatal("expected connection to password-only SSH server to fail")
	}
	if pwSrv.PasswordAttempts.Load() != 0 {
		t.Fatalf("SECURITY VIOLATION: client attempted password auth (%d attempts)", pwSrv.PasswordAttempts.Load())
	}
}

func TestSSHTunnelEncryptedKeyPassphrase(t *testing.T) {
	const pass = "correct-horse-battery-staple"
	keyPath, _, pub := generateTestEd25519Key(t, pass)

	srv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{pub},
	})
	khPath := writeKnownHostsForTest(t, srv.Addr, srv.HostKey)

	// Without PassphraseFn -> fails with ErrPassphraseRequired.
	noPassTun := NewSSHTunnel(RemoteProfile{
		Name:         "enc",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if err := noPassTun.Connect(context.Background()); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired without PassphraseFn, got %v", err)
	}

	// With PassphraseFn -> succeeds.
	prompted := 0
	tun := NewSSHTunnel(RemoteProfile{
		Name:         "enc",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		PassphraseFn: func(p string) (string, error) {
			prompted++
			if p != keyPath {
				t.Errorf("PassphraseFn got path %q, want %q", p, keyPath)
			}
			return pass, nil
		},
	})
	defer tun.Close()

	if err := tun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect with encrypted key: %v", err)
	}
	if prompted != 1 {
		t.Fatalf("expected PassphraseFn to be called once, called %d times", prompted)
	}
}

func TestSSHTunnelHostKeyVerificationMITMAndTOFU(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")
	_, legitimateHostSigner, _ := generateTestEd25519Key(t, "")
	_, mitmHostSigner, _ := generateTestEd25519Key(t, "")

	srv := startTestSSHServer(t, testSSHServerConfig{
		HostSigner:     mitmHostSigner,
		AllowedPubKeys: []ssh.PublicKey{pub},
	})

	// Case 1: known_hosts has legitimate key, server presents MITM key -> HARD FAIL, TOFU never called.
	khWithLegit := writeKnownHostsForTest(t, srv.Addr, legitimateHostSigner.PublicKey())
	tofuCalled := false
	mitmTun := NewSSHTunnel(RemoteProfile{
		Name:         "mitm",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     khWithLegit,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		TrustHostKeyFn: func(host, keyType, fp string) (bool, error) {
			tofuCalled = true
			return true, nil
		},
	})
	err := mitmTun.Connect(context.Background())
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("expected ErrHostKeyMismatch on known_hosts MITM, got %v", err)
	}
	if tofuCalled {
		t.Fatal("SECURITY VIOLATION: TrustHostKeyFn must NEVER be invoked on host-key mismatch")
	}
	var mismatchErr *HostKeyMismatchError
	if !errors.As(err, &mismatchErr) {
		t.Fatalf("expected *HostKeyMismatchError, got %T", err)
	}
	if !strings.Contains(mismatchErr.Expected, ssh.FingerprintSHA256(legitimateHostSigner.PublicKey())) ||
		mismatchErr.Actual != srv.HostKeyFP {
		t.Fatalf("mismatch error fingerprints wrong: expected=%q actual=%q", mismatchErr.Expected, mismatchErr.Actual)
	}

	// Case 2: Pinned profile HostKeyFP mismatch -> HARD FAIL even with empty known_hosts.
	emptyKH := filepath.Join(t.TempDir(), "known_hosts")
	pinnedMismatchTun := NewSSHTunnel(RemoteProfile{
		Name:         "pinned",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
		HostKeyFP:    ssh.FingerprintSHA256(legitimateHostSigner.PublicKey()),
	}, DialOptions{
		KnownHostsPath:     emptyKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		TrustHostKeyFn: func(host, keyType, fp string) (bool, error) {
			tofuCalled = true
			return true, nil
		},
	})
	if err := pinnedMismatchTun.Connect(context.Background()); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("expected ErrHostKeyMismatch on pinned FP mismatch, got %v", err)
	}
	if tofuCalled {
		t.Fatal("TrustHostKeyFn must NEVER be invoked on pinned FP mismatch")
	}

	// Case 3: Unknown host with nil TrustHostKeyFn -> fail closed.
	unknownTun := NewSSHTunnel(RemoteProfile{
		Name:         "unknown",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     emptyKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	if err := unknownTun.Connect(context.Background()); !errors.Is(err, ErrUnknownHostKey) {
		t.Fatalf("expected ErrUnknownHostKey with nil TrustHostKeyFn, got %v", err)
	}

	// Case 4: Unknown host declined by TrustHostKeyFn -> fail closed.
	declinedTun := NewSSHTunnel(RemoteProfile{
		Name:         "declined",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     emptyKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		TrustHostKeyFn: func(host, keyType, fp string) (bool, error) {
			return false, nil
		},
	})
	if err := declinedTun.Connect(context.Background()); !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("expected ErrHostKeyRejected when TOFU declines, got %v", err)
	}

	// Case 5: Unknown host accepted by TrustHostKeyFn -> persists 0600 known_hosts and subsequent nil-TOFU connect succeeds!
	var seenHost, seenType, seenFP string
	acceptedTun := NewSSHTunnel(RemoteProfile{
		Name:         "accepted",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     emptyKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		TrustHostKeyFn: func(host, keyType, fp string) (bool, error) {
			seenHost, seenType, seenFP = host, keyType, fp
			return true, nil
		},
	})
	if err := acceptedTun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect with accepted TOFU: %v", err)
	}
	_ = acceptedTun.Close()

	if seenHost != srv.Addr || seenType != ssh.KeyAlgoED25519 || seenFP != srv.HostKeyFP {
		t.Fatalf("unexpected TOFU args: host=%q type=%q fp=%q", seenHost, seenType, seenFP)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(emptyKH)
		if err != nil {
			t.Fatalf("stat known_hosts: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("known_hosts perm = %04o, want 0600", perm)
		}
	}

	// Second connection with nil TrustHostKeyFn now succeeds via persisted known_hosts!
	recheckTun := NewSSHTunnel(RemoteProfile{
		Name:         "recheck",
		SSHHost:      srv.Host,
		SSHPort:      srv.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
	}, DialOptions{
		KnownHostsPath:     emptyKH,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
	})
	defer recheckTun.Close()
	if err := recheckTun.Connect(context.Background()); err != nil {
		t.Fatalf("expected second connect via persisted known_hosts to succeed: %v", err)
	}
}

func TestSSHTunnelProxyJumpMultiHop(t *testing.T) {
	keyPath, _, pub := generateTestEd25519Key(t, "")

	jump1 := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
	})
	jump2 := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
	})
	target := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys:   []ssh.PublicKey{pub},
		AllowDirectTCPIP: true,
		ExecHandler: func(cmd string) (string, uint32) {
			if cmd == "whoami" {
				return "target-node\n", 0
			}
			return "", 1
		},
	})

	// Configure ~/.ssh/config so jump hops pick up keyPath too and write known_hosts for all 3 servers.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	cfgContent := fmt.Sprintf("Host *\n    IdentityFile %s\n", keyPath)
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}

	khPath := filepath.Join(sshDir, "known_hosts")
	khData := knownhosts.Line([]string{knownhosts.Normalize(jump1.Addr)}, jump1.HostKey) + "\n" +
		knownhosts.Line([]string{knownhosts.Normalize(jump2.Addr)}, jump2.HostKey) + "\n" +
		knownhosts.Line([]string{knownhosts.Normalize(target.Addr)}, target.HostKey) + "\n"
	if err := os.WriteFile(khPath, []byte(khData), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	tun := NewSSHTunnel(RemoteProfile{
		Name:         "jumped",
		SSHHost:      target.Host,
		SSHPort:      target.Port,
		SSHUser:      "ops",
		IdentityFile: keyPath,
		ProxyJump:    fmt.Sprintf("jump1@%s, jump2@%s", jump1.Addr, jump2.Addr),
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
	})
	defer tun.Close()

	if err := tun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect over 2-hop ProxyJump: %v", err)
	}
	out, err := tun.RunCommand(context.Background(), "whoami")
	if err != nil {
		t.Fatalf("RunCommand over ProxyJump: %v", err)
	}
	if strings.TrimSpace(out) != "target-node" {
		t.Fatalf("output = %q, want target-node", out)
	}
	if jump1.PubKeyAttempts.Load() == 0 || jump2.PubKeyAttempts.Load() == 0 || target.PubKeyAttempts.Load() == 0 {
		t.Fatalf("expected pubkey auth on all 3 hops, got j1=%d j2=%d tgt=%d",
			jump1.PubKeyAttempts.Load(), jump2.PubKeyAttempts.Load(), target.PubKeyAttempts.Load())
	}
}

func TestSSHTunnelSSHAgentAuthUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix domain socket ssh-agent test runs on !windows")
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatalf("add key to agent keyring: %v", err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "vg-")
	if err != nil {
		t.Fatalf("mktemp unix sock dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "a.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix agent sock: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = agent.ServeAgent(keyring, c)
			}(conn)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	srv := startTestSSHServer(t, testSSHServerConfig{
		AllowedPubKeys: []ssh.PublicKey{signer.PublicKey()},
	})
	khPath := writeKnownHostsForTest(t, srv.Addr, srv.HostKey)

	tun := NewSSHTunnel(RemoteProfile{
		Name:    "agent-host",
		SSHHost: srv.Host,
		SSHPort: srv.Port,
		SSHUser: "ops",
	}, DialOptions{
		KnownHostsPath:     khPath,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
	})
	defer tun.Close()

	if err := tun.Connect(context.Background()); err != nil {
		t.Fatalf("Connect via ssh-agent: %v", err)
	}
	if !tun.Connected() {
		t.Fatal("expected tunnel connected via ssh-agent")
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
