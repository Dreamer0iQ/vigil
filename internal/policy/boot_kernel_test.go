package policy

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestIsKernelPackageNameExpandedFlavors(t *testing.T) {
	kernels := []string{
		// Core / Debian / Ubuntu
		"linux",
		"kernel",
		"linux-image-6.8.0-45-generic",
		"linux-headers-6.8.0-45-generic",
		"linux-generic",
		"linux-virtual",
		"linux-modules-6.8.0-generic",
		"linux-signed-image-generic",
		"linux-base",
		"linux-aws",
		"linux-gcp",
		"linux-gke",
		"linux-azure",
		"linux-hwe-6.8",
		"linux-kvm",
		"linux-lowlatency",
		"linux-oem-22.04",
		"linux-oracle",
		"linux-raspi",
		"linux-ibm",
		"linux-intel",
		"linux-nvidia",
		"linux-realtime",
		// Alpine
		"linux-lts",
		"linux-lts-dev",
		"linux-virt",
		"linux-edge",
		"linux-rpi",
		"linux-rpi4",
		// Proxmox
		"pve-kernel",
		"pve-kernel-6.2.16-20-pve",
		"proxmox-kernel",
		"proxmox-kernel-6.8.12-4-pve-signed",
		"proxmox-default-kernel",
		// RHEL / Fedora / SUSE
		"kernel-core",
		"kernel-modules",
		"kernel-default",
	}
	for _, pkg := range kernels {
		if !IsKernelPackageName(pkg) {
			t.Errorf("IsKernelPackageName(%q) = false, want true", pkg)
		}
	}

	nonKernels := []string{
		"",
		"openssl",
		"curl",
		"nginx",
		"util-linux",
		"libselinux1",
		"linux-libc-dev",
		"openssh-server",
	}
	for _, pkg := range nonKernels {
		if IsKernelPackageName(pkg) {
			t.Errorf("IsKernelPackageName(%q) = true, want false", pkg)
		}
	}
}

func TestPackageOwnsBootFiles(t *testing.T) {
	type callRecord struct {
		env  []string
		name string
		args []string
	}
	var lastCall callRecord

	cases := []struct {
		name     string
		mgr      string
		pkg      string
		output   string
		runErr   error
		wantBin  string
		wantArgs []string
		wantOwns bool
		wantErr  bool
	}{
		{
			name:     "dpkg_owns_vmlinuz",
			mgr:      "apt-get",
			pkg:      "custom-kern-pkg",
			output:   "/.\n/boot\n/boot/vmlinuz-6.8.0-custom\n/lib/modules/6.8.0\n",
			wantBin:  "dpkg-query",
			wantArgs: []string{"-L", "--", "custom-kern-pkg"},
			wantOwns: true,
		},
		{
			name:     "dpkg_only_boot_dir_not_files",
			mgr:      "dpkg",
			pkg:      "base-files",
			output:   "/.\n/boot\n/etc\n/usr/share/doc/base-files\n",
			wantBin:  "dpkg-query",
			wantArgs: []string{"-L", "--", "base-files"},
			wantOwns: false,
		},
		{
			name:     "rpm_owns_boot_initramfs",
			mgr:      "dnf",
			pkg:      "custom-rpm-kern",
			output:   "/boot/initramfs-6.6.img\n/usr/lib/modules/6.6\n",
			wantBin:  "rpm",
			wantArgs: []string{"-ql", "--", "custom-rpm-kern"},
			wantOwns: true,
		},
		{
			name:     "rpm_regular_pkg",
			mgr:      "yum",
			pkg:      "openssl",
			output:   "/usr/bin/openssl\n/usr/share/doc/openssl/boot/notes.txt\n",
			wantBin:  "rpm",
			wantArgs: []string{"-ql", "--", "openssl"},
			wantOwns: false,
		},
		{
			name:     "apk_relative_boot_path",
			mgr:      "apk",
			pkg:      "custom-alpine-kern",
			output:   "custom-alpine-kern-6.6.1-r0 contains:\nboot/vmlinuz-custom\nboot/config-custom\nlib/modules/6.6.1\n",
			wantBin:  "apk",
			wantArgs: []string{"info", "-L", "--", "custom-alpine-kern"},
			wantOwns: true,
		},
		{
			name:     "apk_regular_pkg",
			mgr:      "apk",
			pkg:      "curl",
			output:   "curl-8.10.0-r0 contains:\nusr/bin/curl\n",
			wantBin:  "apk",
			wantArgs: []string{"info", "-L", "--", "curl"},
			wantOwns: false,
		},
		{
			name:    "runner_error_propagated",
			mgr:     "apt-get",
			pkg:     "openssl",
			runErr:  errors.New("dpkg-query failed"),
			wantBin: "dpkg-query",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lastCall = callRecord{}
			restore := SetBootFilesRunner(func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
				lastCall = callRecord{env: slices.Clone(env), name: name, args: slices.Clone(args)}
				return []byte(tc.output), tc.runErr
			})
			defer restore()

			owns, err := PackageOwnsBootFiles(context.Background(), tc.mgr, tc.pkg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (owns=%v)", owns)
				}
				return
			}
			if err != nil {
				t.Fatalf("PackageOwnsBootFiles(%q, %q): %v", tc.mgr, tc.pkg, err)
			}
			if owns != tc.wantOwns {
				t.Fatalf("PackageOwnsBootFiles(%q, %q) = %v, want %v", tc.mgr, tc.pkg, owns, tc.wantOwns)
			}
			if !slices.Contains(lastCall.env, "LC_ALL=C") {
				t.Fatalf("expected LC_ALL=C in env, got %v", lastCall.env)
			}
			if lastCall.name != tc.wantBin {
				t.Fatalf("runner bin = %q, want %q", lastCall.name, tc.wantBin)
			}
			if !slices.Equal(lastCall.args, tc.wantArgs) {
				t.Fatalf("runner args = %v, want %v", lastCall.args, tc.wantArgs)
			}
		})
	}

	// Invalid package name and unsupported manager fail closed without invoking runner.
	called := false
	restore := SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
		called = true
		return nil, nil
	})
	defer restore()

	if _, err := PackageOwnsBootFiles(context.Background(), "apt-get", "--flag"); err == nil {
		t.Fatalf("expected invalid package name rejected")
	}
	if _, err := PackageOwnsBootFiles(context.Background(), "pacman", "openssl"); err == nil {
		t.Fatalf("expected unsupported manager rejected")
	}
	if called {
		t.Fatalf("runner must not be called for invalid pkg or unsupported mgr")
	}
}
