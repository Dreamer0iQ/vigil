package policy

import (
	"slices"
	"testing"
)

func TestIsDeniedSecretPath(t *testing.T) {
	denied := []string{
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/shadow-",
		"/etc/gshadow-",
		"/etc/master.passwd",
		"/etc/vigil",
		"/etc/vigil/node.key",
		"/etc/vigil/config.yaml",
		"/etc/vigil/vigil.env",
		"/etc/vigil/hub.env",
		"/etc/vigil/agent.env",
		"/etc/vigil/sub/secret.json",
		"/proc/1/environ",
		"/proc/self/environ",
		"/etc/nginx/.env",
		"/etc/nginx/.env.prod",
		"/etc/nginx/prod.env",
		"/etc/systemd/system/app.env.local",
		".env",
		".env.staging",
		"service.env",
		"/etc/nginx/htpasswd",
		"/etc/nginx/.htpasswd",
		"/etc/nginx/admin.htpasswd",
		"/root/.netrc",
		"/home/app/.pgpass",
		"/etc/nginx/ssl/server.key",
		"/etc/nginx/ssl/server.pem",
		"/etc/caddy/cert.p12",
		"/etc/caddy/bundle.pfx",
		"/etc/caddy/trust.jks",
		"/tmp/vault.kdbx",
		"/etc/ssh/ssh_host_rsa_key",
		"/etc/ssh/ssh_host_ed25519_key",
		"/root/.ssh/id_rsa",
		"/root/.ssh/id_ed25519",
		"/root/.ssh/id_ecdsa",
		"/root/.ssh/id_dsa",
		"/root/.ssh/id_rsa.bak",
		"/root/.ssh/id_ed25519_deploy",
		"/etc/vigil/../etc/shadow",
		"/tmp/file\x00.txt",
	}
	for _, p := range denied {
		if !IsDeniedSecretPath(p) {
			t.Errorf("IsDeniedSecretPath(%q) = false, want true", p)
		}
	}

	allowed := []string{
		"",
		"/etc/nginx/nginx.conf",
		"/etc/nginx/sites-enabled/app.conf",
		"/etc/caddy/Caddyfile",
		"/etc/ssh/sshd_config",
		"/etc/systemd/system/app.service",
		"/var/log/syslog",
		"/root/.ssh/id_rsa.pub",
		"/root/.ssh/id_ed25519.pub",
		"/root/.ssh/id_ecdsa.pub",
		"/root/.ssh/id_dsa.pub",
		"/etc/ssh/ssh_host_ed25519_key.pub",
		"/home/user/.ssh/authorized_keys",
	}
	for _, p := range allowed {
		if IsDeniedSecretPath(p) {
			t.Errorf("IsDeniedSecretPath(%q) = true, want false", p)
		}
	}
}

func TestIsAllowedPkgCachePathAndSubdirs(t *testing.T) {
	subdirs := AllowedCacheSubdirs()
	wantSubdirs := []string{"go-build", "huggingface", "node-gyp", "npm", "pip", "pnpm", "torch", "uv", "yarn"}
	if !slices.Equal(subdirs, wantSubdirs) {
		t.Fatalf("AllowedCacheSubdirs() = %v, want %v", subdirs, wantSubdirs)
	}
	// Returned slice must be an isolated copy.
	subdirs[0] = "mutated"
	if got := AllowedCacheSubdirs(); got[0] != "go-build" {
		t.Fatalf("AllowedCacheSubdirs() was mutated via returned slice: %v", got)
	}

	for _, sub := range wantSubdirs {
		for _, p := range []string{"/root/.cache/" + sub, "/home/deploy_1/.cache/" + sub} {
			if got, ok := IsAllowedPkgCachePath(p); !ok || got != p {
				t.Errorf("IsAllowedPkgCachePath(%q) = (%q, %v), want (%q, true)", p, got, ok, p)
			}
		}
	}
	for _, p := range []string{
		"/root/.npm/_cacache",
		"/home/alice/.npm/_cacache",
		"/root/go/pkg/mod/cache",
		"/home/alice/go/pkg/mod/cache",
	} {
		if got, ok := IsAllowedPkgCachePath(p); !ok || got != p {
			t.Errorf("IsAllowedPkgCachePath(%q) = (%q, %v), want (%q, true)", p, got, ok, p)
		}
	}

	rejected := []string{
		"",
		"/etc",
		"/var/lib/postgresql",
		"/root/.cache/../.ssh",
		"/root/.cache/pip\x00",
		"/home/alice/.cache/pip/",
		"/root//.cache/pip",
		"relative/.cache/pip",
		"/root/.cache/playwright",
		"/home/alice/.cache/cypress",
		"/home/Alice/.cache/pip",
		"/home/../root/.cache/pip",
		"/home/alice/.npm",
		"/root/go/pkg/mod",
	}
	for _, p := range rejected {
		if got, ok := IsAllowedPkgCachePath(p); ok {
			t.Errorf("IsAllowedPkgCachePath(%q) = (%q, true), want rejected", p, got)
		}
	}
}
