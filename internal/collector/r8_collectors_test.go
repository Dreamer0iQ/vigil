package collector

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestAuditPostDeployDirsSystemdOpenRootRejectsExternalSymlinks(t *testing.T) {
	systemdDir := t.TempDir()
	outsideDir := t.TempDir()

	// Regular unit file inside systemdDir -> MUST be audited.
	regularUnit := filepath.Join(systemdDir, "custom-app.service")
	if err := os.WriteFile(regularUnit, []byte("[Service]\nUser=root\nWorkingDirectory=/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Regular drop-in inside systemdDir -> MUST be audited.
	dropDir := filepath.Join(systemdDir, "custom-app.service.d")
	if err := os.MkdirAll(dropDir, 0o755); err != nil {
		t.Fatal(err)
	}
	regularDropIn := filepath.Join(dropDir, "override.conf")
	if err := os.WriteFile(regularDropIn, []byte("[Service]\nUser=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// External files that must NOT be read through symlinks escaping systemdDir.
	outsideUnit := filepath.Join(outsideDir, "outside.service")
	if err := os.WriteFile(outsideUnit, []byte("[Service]\nUser=root\nWorkingDirectory=/root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDropConf := filepath.Join(outsideDir, "outside-drop.conf")
	if err := os.WriteFile(outsideDropConf, []byte("[Service]\nUser=root\nWorkingDirectory=/root\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked unit file pointing outside systemdDir -> MUST be rejected.
	if err := os.Symlink(outsideUnit, filepath.Join(systemdDir, "escape-unit.service")); err != nil {
		t.Fatal(err)
	}

	// 2. Symlinked drop-in .conf pointing outside systemdDir -> MUST be rejected.
	if err := os.Symlink(outsideDropConf, filepath.Join(dropDir, "escape-drop.conf")); err != nil {
		t.Fatal(err)
	}

	// 3. Symlinked *.service.d directory pointing outside systemdDir -> MUST be rejected.
	if err := os.Symlink(outsideDir, filepath.Join(systemdDir, "escape-dir.service.d")); err != nil {
		t.Fatal(err)
	}

	// 4. FIFO named *.service inside systemdDir -> MUST be rejected without blocking.
	if err := syscall.Mkfifo(filepath.Join(systemdDir, "hang.service"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Oversized regular unit file (> 64 KiB) -> MUST be skipped.
	oversized := "[Service]\nUser=root\n#" + strings.Repeat("a", 70*1024) + "\n"
	if err := os.WriteFile(filepath.Join(systemdDir, "oversized.service"), []byte(oversized), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := AuditPostDeployDirs([]string{systemdDir}, nil)
	got := make(map[string]bool, len(findings))
	for _, f := range findings {
		got[f.Rule+":"+filepath.Base(f.File)] = true
	}

	for _, want := range []string{
		"systemd_user_root:custom-app.service",
		"systemd_bad_workdir:custom-app.service",
		"systemd_user_root:override.conf",
	} {
		if !got[want] {
			t.Errorf("expected regular unit finding %s, got %+v", want, findings)
		}
	}

	for _, forbidden := range []string{
		"systemd_user_root:escape-unit.service",
		"systemd_bad_workdir:escape-unit.service",
		"systemd_user_root:escape-drop.conf",
		"systemd_bad_workdir:escape-drop.conf",
		"systemd_user_root:outside-drop.conf",
		"systemd_bad_workdir:outside-drop.conf",
		"systemd_user_root:oversized.service",
	} {
		if got[forbidden] {
			t.Errorf("unexpected finding %s (external symlink or oversized file should be skipped): %+v", forbidden, findings)
		}
	}
}

func TestSurvivalParseProcMountsContainerOverlayRootfs(t *testing.T) {
	procDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal: 4096000 kB\nMemAvailable: 3600000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Container /proc/mounts: "/" is overlay, "/boot" is ext4, plus Docker/containerd overlay submounts and pseudo/network FSes.
	overlayMountsContent := strings.Join([]string{
		"proc /proc proc rw,nosuid,nodev,noexec 0 0",
		"tmpfs /run tmpfs rw,nosuid 0 0",
		"overlay / overlay rw,relatime,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/1/diff 0 0",
		"/dev/vda1 /boot ext4 rw,relatime 0 0",
		"overlay /var/lib/docker/overlay2/abc123/merged overlay rw 0 0",
		"overlayfs /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs overlayfs rw 0 0",
		"10.0.0.5:/export /mnt/nfs nfs4 rw 0 0",
	}, "\n") + "\n"

	mountsFile := filepath.Join(procDir, "mounts")
	if err := os.WriteFile(mountsFile, []byte(overlayMountsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	got := parseProcMounts(mountsFile)
	want := []string{"/", "/boot"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseProcMounts(overlay / + ext4 /boot) = %v, want %v", got, want)
	}

	// Also verify overlayfs specifically at "/" alongside ext4 /boot.
	overlayfsMountsFile := filepath.Join(procDir, "mounts-overlayfs")
	overlayfsContent := strings.Join([]string{
		"overlayfs / overlayfs rw 0 0",
		"/dev/sda1 /boot ext4 rw 0 0",
		"overlay /var/lib/docker/overlay2/xyz/merged overlay rw 0 0",
		"tmpfs / tmpfs rw 0 0", // non-overlay pseudo-FS on / must remain excluded (and / already seen)
	}, "\n") + "\n"
	if err := os.WriteFile(overlayfsMountsFile, []byte(overlayfsContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if gotFS := parseProcMounts(overlayfsMountsFile); !slices.Equal(gotFS, want) {
		t.Fatalf("parseProcMounts(overlayfs / + ext4 /boot) = %v, want %v", gotFS, want)
	}

	// End-to-end survival collection: "/" on overlay at 96% full must NOT be silently skipped when /boot on ext4 is healthy.
	sc := NewSurvivalCollector("container-node", 10*time.Second, nil)
	sc.SetProcRoot(procDir)
	sc.SetProcMountsPath(mountsFile)

	sc.SetStatDevFunc(func(path string) (uint64, error) {
		switch path {
		case "/":
			return 100, nil
		case "/boot":
			return 200, nil
		default:
			return 0, os.ErrNotExist
		}
	})

	statfsCalls := make(map[string]int)
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		statfsCalls[path]++
		switch path {
		case "/":
			return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 4 << 30, AvailBytes: 4 << 30, InodesTotal: 100000, InodesFree: 90000}, nil // 96% full -> Critical
		case "/boot":
			return StatfsResult{TotalBytes: 1 << 30, FreeBytes: 800 << 20, AvailBytes: 800 << 20, InodesTotal: 10000, InodesFree: 9500}, nil // ~22% full
		default:
			return StatfsResult{}, os.ErrNotExist
		}
	})

	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if statfsCalls["/"] != 1 || statfsCalls["/boot"] != 1 {
		t.Fatalf("expected statfs on both / and /boot, got %+v", statfsCalls)
	}
	if sc.LatestDiskMount() != "/" || sc.Latest().DiskPct != 96.0 || sc.Latest().Status != core.SurvivalCritical {
		t.Fatalf("expected critical overlay rootfs / at 96%%, got mount=%q pct=%.2f status=%s",
			sc.LatestDiskMount(), sc.Latest().DiskPct, sc.Latest().Status)
	}
	if len(sigs) != 1 || sigs[0].RawData["disk_mount"] != "/" {
		t.Fatalf("expected survival signal for /, got %+v", sigs)
	}
}
