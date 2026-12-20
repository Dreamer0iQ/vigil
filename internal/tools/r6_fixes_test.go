package tools

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestOpenRegularNoFollowRejectsSymlinkFIFOAndDir(t *testing.T) {
	tmp := t.TempDir()

	regPath := filepath.Join(tmp, "ok.conf")
	if err := os.WriteFile(regPath, []byte("hello-regular\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(tmp, "link.conf")
	if err := os.Symlink(regPath, symPath); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(tmp, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	dirPath := filepath.Join(tmp, "subdir")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Regular file opens and reads cleanly.
	f, err := openRegularNoFollow(regPath)
	if err != nil {
		t.Fatalf("openRegularNoFollow(regular): %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "hello-regular\n" {
		t.Fatalf("regular file read = (%q, %v), want hello-regular", string(data), err)
	}

	// 2. Symlink MUST be rejected atomically by O_NOFOLLOW (ELOOP).
	if sf, err := openRegularNoFollow(symPath); err == nil {
		_ = sf.Close()
		t.Fatal("expected openRegularNoFollow to reject symlink with O_NOFOLLOW")
	} else if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("expected ELOOP on symlink, got: %v", err)
	}

	// 3. FIFO MUST be rejected without hanging (O_NONBLOCK + !Mode().IsRegular()).
	if ff, err := openRegularNoFollow(fifoPath); err == nil {
		_ = ff.Close()
		t.Fatal("expected openRegularNoFollow to reject FIFO")
	}

	// 4. Directory MUST be rejected (!Mode().IsRegular()).
	if df, err := openRegularNoFollow(dirPath); err == nil {
		_ = df.Close()
		t.Fatal("expected openRegularNoFollow to reject directory")
	}
}

func TestRegistryExecuteTruncatesAtUTF8RuneBoundary(t *testing.T) {
	reg := NewEmptyRegistry(policy.NewGuard(config.DefaultConfig()), policy.NewRedactor())

	// Build a payload > 16384 bytes where a 3-byte UTF-8 rune ("Ж"/"€" = 3 bytes)
	// and a 4-byte emoji ("🔒" = 4 bytes) straddle byte offset 16384.
	prefix := strings.Repeat("a", 16382)
	payload := prefix + "€🔒trailing-data"
	if !utf8.ValidString(payload) {
		t.Fatal("test setup payload must be valid UTF-8")
	}

	reg.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "utf8_big",
			Description:    "returns large utf8 string",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(_ context.Context, _ json.RawMessage) (string, error) {
			return payload, nil
		},
	})

	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "tc-utf8",
		Name:      "utf8_big",
		Arguments: `{}`,
	}, false)
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Content)
	}
	const suffix = "\n...[truncated]"
	if !strings.HasSuffix(res.Content, suffix) {
		t.Fatalf("expected truncated suffix, got tail: %q", res.Content[len(res.Content)-30:])
	}
	if !utf8.ValidString(res.Content) {
		t.Fatal("truncated tool output contains invalid split UTF-8 rune")
	}
	body := strings.TrimSuffix(res.Content, suffix)
	if len(body) != 16382 {
		t.Fatalf("expected truncation at rune boundary 16382 (before 3-byte €), got %d", len(body))
	}
}
