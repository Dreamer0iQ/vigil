package policy

import (
	"errors"
	"testing"

	"vigil/internal/config"
)

func TestR10GuardZonedIPv6LinkLocalProtected(t *testing.T) {
	g := NewGuard(config.DefaultConfig())

	for _, ip := range []string{"fe80::1%eth0", "fe80::abcd:1234%ens3", "fe80::1"} {
		if !g.IsOwnerIP(ip) {
			t.Errorf("IsOwnerIP(%q) = false, want true (link-local anti-lockout)", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); !errors.Is(err, ErrAntiLockout) {
			t.Errorf("CheckAction(block_ip, %q) = %v, want ErrAntiLockout", ip, err)
		}
	}
}
