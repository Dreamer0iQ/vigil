package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

func TestHubVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out.String(), "vigil-hub ") {
			t.Fatalf("run(%v) stdout = %q, want vigil-hub version", args, out.String())
		}
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"--help"}, &out, &errBuf); err != nil {
		t.Fatalf("run(--help) error: %v", err)
	}
	if !strings.Contains(out.String(), "--config") {
		t.Fatalf("help missing --config: %q", out.String())
	}
}

func TestHubNonLinuxGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux guard applies only when GOOS != linux")
	}
	var out, errBuf bytes.Buffer
	err := run([]string{"--config", "/tmp/config.yaml"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "Linux hosts only") {
		t.Fatalf("expected Linux-only error, got %v", err)
	}
}
