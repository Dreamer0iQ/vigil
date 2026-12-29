package remote

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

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
