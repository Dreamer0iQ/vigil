package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
