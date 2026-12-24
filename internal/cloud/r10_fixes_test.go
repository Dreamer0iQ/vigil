package cloud

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

func TestR10ZonedIPv6AndUnifiedSSRFBlocklist(t *testing.T) {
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

	dialFn := safeEgressDialFunc(nil)
	ctx := context.Background()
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
		if !errors.Is(err, netguard.ErrBlockedIP) {
			t.Errorf("safeEgressDialFunc(%q) = %v, want netguard.ErrBlockedIP", hostPort, err)
		}
	}

	node := core.NodeInfo{ID: "n-r10", Name: "node-r10", CloudInstanceID: "12345"}
	for _, targetURL := range []string{
		"http://[fe80::1%25eth0]/latest/meta-data/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
		"http://[64:ff9b:1::1]/latest/meta-data/",
	} {
		wh := New(config.CloudConfig{
			Provider:   "webhook",
			WebhookURL: targetURL,
		})
		if err := wh.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Errorf("webhook PowerOff(%q) = %v, want netguard.ErrBlockedIP", targetURL, err)
		}
	}
}
