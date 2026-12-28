//go:build linux

package collector

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestV052OwnerSuppressSelfWriteIgnoresInotifyLinux(t *testing.T) {
	vigilDir := filepath.Join(t.TempDir(), "etc-vigil")
	cfgPath := filepath.Join(vigilDir, "config.yaml")
	swapPath := filepath.Join(vigilDir, ".config.yaml.swp")

	ic := NewIntrusionCollector("hub-de-1", time.Minute, nil, nil, nil)
	ic.SetConfigDir(vigilDir)
	ic.SuppressSelfWrite(cfgPath, 5*time.Second)

	now := time.Now()
	if !ic.shouldIgnoreInotifyEvent(cfgPath, syscall.IN_MODIFY, false, now.Add(time.Second)) {
		t.Fatal("expected inotify write on config.yaml suppressed during owner SuppressSelfWrite window")
	}
	if !ic.shouldIgnoreInotifyEvent(swapPath, syscall.IN_CREATE|syscall.IN_MODIFY, false, now.Add(time.Second)) {
		t.Fatal("expected inotify editor swap in config dir suppressed during owner SuppressSelfWrite window")
	}
}
