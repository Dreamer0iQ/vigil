//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/core"
)

func TestV052H5NodeYesSkipsRestartBeforeRepin(t *testing.T) {
	// Put a fake `systemctl` returning active (exit 0) for `is-active --quiet vigil`,
	// while failing if `systemctl restart` were ever attempted!
	binDir := t.TempDir()
	restartMarker := filepath.Join(binDir, "restarted")
	fakeCtl := filepath.Join(binDir, "systemctl")
	script := `#!/bin/sh
if [ "$1" = "is-active" ]; then
  exit 0
fi
if [ "$1" = "restart" ]; then
  touch "` + restartMarker + `"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeCtl, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	target := filepath.Join(binDir, "vigil")
	backup := filepath.Join(binDir, ".vigil.prev.test")
	_ = os.WriteFile(target, []byte("BIN"), 0o755)
	_ = os.WriteFile(backup, []byte("OLD"), 0o755)

	var outBuf, errBuf bytes.Buffer
	if err := finalizePlatformUpdate(
		context.Background(),
		&outBuf,
		&errBuf,
		platformUpdateInfo{role: core.RoleNode, nodeID: "edge-h5"},
		target,
		backup,
		strings.Repeat("a", 64),
		updateFlags{yes: true},
	); err != nil {
		t.Fatalf("finalizePlatformUpdate with -y on node failed: %v", err)
	}
	if _, err := os.Stat(restartMarker); !os.IsNotExist(err) {
		t.Fatal("H5 violation: vigil upd -y on RoleNode MUST NOT auto-restart vigil.service before Hub re-pin")
	}
	if !strings.Contains(errBuf.String(), "skipping vigil.service restart") || !strings.Contains(outBuf.String(), "re-pin edge-h5") {
		t.Fatalf("expected re-pin instructions and restart skip warning; stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}

	// Explicit --auto-restart DOES restart when requested.
	outBuf.Reset()
	errBuf.Reset()
	_ = os.WriteFile(backup, []byte("OLD"), 0o755)
	if err := finalizePlatformUpdate(
		context.Background(),
		&outBuf,
		&errBuf,
		platformUpdateInfo{role: core.RoleNode, nodeID: "edge-h5"},
		target,
		backup,
		strings.Repeat("a", 64),
		updateFlags{autoRestart: true},
	); err != nil {
		t.Fatalf("finalizePlatformUpdate with --auto-restart failed: %v", err)
	}
	if _, err := os.Stat(restartMarker); err != nil {
		t.Fatalf("expected explicit --auto-restart to run systemctl restart: %v", err)
	}
}
