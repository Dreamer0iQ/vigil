package hub

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/store"
)

func TestR10WatchdogZonedIPv6AndUnifiedSSRFBlocklist(t *testing.T) {
	blockedAddrs := []string{
		"fe80::1%eth0",
		"fe80::1",
		"192.0.0.192",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
	}
	for _, raw := range blockedAddrs {
		addr := netip.MustParseAddr(raw)
		if reason, blocked := isBlockedEgressIP(addr); !blocked {
			t.Errorf("isBlockedEgressIP(%q) = false, want blocked", raw)
		} else if reason == "" {
			t.Errorf("isBlockedEgressIP(%q) returned empty reason", raw)
		}
	}

	ctx := context.Background()
	dialFn := safeEgressDialContext(nil)
	for _, hostPort := range []string{
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
	} {
		conn, err := dialFn(ctx, "tcp", hostPort)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "egress SSRF blocked") {
			t.Errorf("safeEgressDialContext(%q) = %v, want egress SSRF blocked", hostPort, err)
		}
	}

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:        st,
		Bus:          bus.New(),
		ProbeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	for _, target := range []string{
		"http://[fe80::1%25eth0]/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/",
		"http://[64:ff9b:1::1]/",
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
	} {
		res, probeErr := srv.ProbeNodeExternal(ctx, target)
		if probeErr == nil || !strings.Contains(probeErr.Error(), "egress SSRF blocked") {
			t.Errorf("ProbeNodeExternal(%q) err = %v (res=%+v), want egress SSRF blocked", target, probeErr, res)
		}
	}
}
