//go:build linux

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestV052SetupDetectsVigilAuthorizedKeys(t *testing.T) {
	root := t.TempDir()
	vigilHome := filepath.Join(root, "home", "vigil")
	vigilKeys := filepath.Join(vigilHome, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(vigilKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vigilKeys, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestVigilKey\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	userHome := filepath.Join(root, "home", "op")
	userKeys := filepath.Join(userHome, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(userKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userKeys, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOpKey\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := detectAuthorizedKeysFilesWithEnv(filepath.Join(root, "root"), "op", func(u string) string {
		if u == "vigil" {
			return vigilHome
		}
		if u == "op" {
			return userHome
		}
		return ""
	})
	if !slices.Contains(got, vigilKeys) {
		t.Fatalf("expected detectAuthorizedKeysFilesWithEnv to include %q, got %v", vigilKeys, got)
	}
	if !slices.Contains(got, userKeys) {
		t.Fatalf("expected detectAuthorizedKeysFilesWithEnv to include %q, got %v", userKeys, got)
	}
}
