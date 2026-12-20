package tools

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadConfigSnippetOpenRootAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()

	nginxDir := filepath.Join(base, "etc", "nginx")
	confDir := filepath.Join(nginxDir, "conf.d")
	availDir := filepath.Join(nginxDir, "sites-available")
	enabledDir := filepath.Join(nginxDir, "sites-enabled")
	sshDir := filepath.Join(base, "etc", "ssh")
	for _, d := range []string{confDir, availDir, enabledDir, sshDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	roots := configSnippetRoots{
		exactFiles: []string{filepath.Join(sshDir, "sshd_config")},
		prefixes:   []string{nginxDir + string(filepath.Separator)},
	}

	// Normal nested config file under allowed prefix root.
	appConf := filepath.Join(confDir, "app.conf")
	if err := os.WriteFile(appConf, []byte("server {\n  listen 80;\n  server_name example.com;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readConfigSnippetInRoots(appConf, 2, roots)
	if err != nil {
		t.Fatalf("readConfigSnippetInRoots(app.conf): %v", err)
	}
	if got != "server {\n  listen 80;\n" {
		t.Fatalf("readConfigSnippetInRoots(app.conf, 2) = %q, want first 2 lines", got)
	}

	// Normal direct child config file (exact file match, parentRel == ".").
	sshdConf := filepath.Join(sshDir, "sshd_config")
	if err := os.WriteFile(sshdConf, []byte("PermitRootLogin no\nPasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gotSSH, err := readConfigSnippetInRoots(sshdConf, 10, roots)
	if err != nil {
		t.Fatalf("readConfigSnippetInRoots(sshd_config): %v", err)
	}
	if !strings.Contains(gotSSH, "PermitRootLogin no") {
		t.Fatalf("unexpected sshd_config snippet: %q", gotSSH)
	}

	// In-root symlink (sites-enabled/default -> ../sites-available/default) succeeds safely.
	availConf := filepath.Join(availDir, "default")
	if err := os.WriteFile(availConf, []byte("location / { proxy_pass http://127.0.0.1:8080; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	enabledLink := filepath.Join(enabledDir, "default")
	if err := os.Symlink(filepath.Join("..", "sites-available", "default"), enabledLink); err != nil {
		t.Fatal(err)
	}
	gotLink, err := readConfigSnippetInRoots(enabledLink, 10, roots)
	if err != nil {
		t.Fatalf("readConfigSnippetInRoots(in-root symlink): %v", err)
	}
	if !strings.Contains(gotLink, "proxy_pass") {
		t.Fatalf("unexpected in-root symlink snippet: %q", gotLink)
	}

	// External secret target outside allowed root.
	outsideSecret := filepath.Join(outside, "secret.conf")
	if err := os.WriteFile(outsideSecret, []byte("TOP_SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. File symlink escaping allowed root MUST be rejected.
	escapeFile := filepath.Join(confDir, "escape.conf")
	if err := os.Symlink(outsideSecret, escapeFile); err != nil {
		t.Fatal(err)
	}
	if out, err := readConfigSnippetInRoots(escapeFile, 10, roots); err == nil {
		t.Fatalf("expected file symlink escape to be rejected, got %q", out)
	}

	// 2. Intermediate-directory symlink escaping allowed root MUST be rejected both via
	//    full path resolution and directly via os.OpenRoot (TOCTOU parent-dir swap parity).
	swapDir := filepath.Join(nginxDir, "swapdir")
	if err := os.Symlink(outside, swapDir); err != nil {
		t.Fatal(err)
	}
	if out, err := readConfigSnippetInRoots(filepath.Join(swapDir, "secret.conf"), 10, roots); err == nil {
		t.Fatalf("expected intermediate dir symlink escape to be rejected, got %q", out)
	}
	if out, err := readConfigSnippetFromRoot(nginxDir, filepath.Join("swapdir", "secret.conf"), 10); err == nil {
		t.Fatalf("expected os.OpenRoot to block TOCTOU parent-dir symlink swap, got %q", out)
	}

	// 3. Final-component symlink inside root MUST be rejected by openRegularNoFollowInRoot (O_NOFOLLOW).
	if out, err := readConfigSnippetFromRoot(nginxDir, filepath.Join("sites-enabled", "default"), 10); err == nil {
		t.Fatalf("expected O_NOFOLLOW to reject final-component symlink in readConfigSnippetFromRoot, got %q", out)
	}

	// 4. Symlink inside allowed root pointing to a denied key file MUST be rejected.
	keyFile := filepath.Join(nginxDir, "server.key")
	if err := os.WriteFile(keyFile, []byte("PRIVATE KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyLink := filepath.Join(confDir, "innocent.conf")
	if err := os.Symlink(keyFile, keyLink); err != nil {
		t.Fatal(err)
	}
	if out, err := readConfigSnippetInRoots(keyLink, 10, roots); err == nil {
		t.Fatalf("expected symlink to .key file to be rejected, got %q", out)
	}

	// 5. FIFO inside allowed root MUST be rejected without blocking.
	fifoPath := filepath.Join(confDir, "hang.conf")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := readConfigSnippetInRoots(fifoPath, 10, roots); err == nil {
		t.Fatalf("expected FIFO to be rejected without blocking, got %q", out)
	}

	// 6. htpasswd / .htpasswd files (direct and via symlink) MUST be rejected.
	for _, name := range []string{".htpasswd", "htpasswd", "admin.htpasswd"} {
		hp := filepath.Join(nginxDir, name)
		if err := os.WriteFile(hp, []byte("admin:$apr1$hash$value\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := readConfigSnippetInRoots(hp, 10, roots); err == nil {
			t.Fatalf("expected %s to be denied by read_config_snippet, got %q", name, out)
		}
	}
	htLink := filepath.Join(confDir, "auth-link.conf")
	if err := os.Symlink(filepath.Join(nginxDir, ".htpasswd"), htLink); err != nil {
		t.Fatal(err)
	}
	if out, err := readConfigSnippetInRoots(htLink, 10, roots); err == nil {
		t.Fatalf("expected symlink to .htpasswd to be denied, got %q", out)
	}
}
