//go:build linux

package execd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/policy"
)

// TestLinuxRealSOPeerCred verifies kernel-enforced SO_PEERCRED authentication
// over a real Linux Unix domain socket without any mock PeerCredFunc.
func TestLinuxRealSOPeerCred(t *testing.T) {
	uid := uint32(os.Geteuid())
	pid := int32(os.Getpid())

	sockPath := filepath.Join(t.TempDir(), "real-peercred.sock")
	srv, err := NewServer(ServerConfig{
		SocketPath:  sockPath,
		SocketGID:   -1,
		AllowedUIDs: []uint32{uid},
		AllowRoot:   uid == 0,
		Guard:       policy.NewGuard(config.DefaultConfig()),
		Registry:    &stubRegistry{},
	})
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
	defer func() {
		cancel()
		_ = srv.Close()
		<-done
	}()

	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer pingCancel()
	health, err := NewClient(sockPath).Ping(pingCtx)
	if err != nil {
		t.Fatalf("Ping with real SO_PEERCRED failed: %v", err)
	}
	if health.PeerUID != uid || health.PeerPID != pid {
		t.Fatalf("SO_PEERCRED got uid=%d pid=%d, want uid=%d pid=%d", health.PeerUID, health.PeerPID, uid, pid)
	}

	// Verify mismatched UID is rejected by real SO_PEERCRED.
	otherUID := uid + 1
	sockPath2 := filepath.Join(t.TempDir(), "real-peercred-deny.sock")
	srv2, err := NewServer(ServerConfig{
		SocketPath:  sockPath2,
		SocketGID:   -1,
		AllowedUIDs: []uint32{otherUID},
		AllowRoot:   false,
		Guard:       policy.NewGuard(config.DefaultConfig()),
		Registry:    &stubRegistry{},
	})
	if err != nil {
		t.Fatalf("NewServer(deny): %v", err)
	}
	if err := srv2.Listen(); err != nil {
		t.Fatalf("Listen(deny): %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_ = srv2.Serve(ctx2)
	}()
	defer func() {
		cancel2()
		_ = srv2.Close()
		<-done2
	}()

	if _, err := NewClient(sockPath2).Ping(pingCtx); err == nil {
		t.Fatalf("expected real SO_PEERCRED rejection for uid=%d when only uid=%d is allowed", uid, otherUID)
	}
}
