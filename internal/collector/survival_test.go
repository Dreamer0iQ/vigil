package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestSurvivalDynamicProcMountsAndFallback(t *testing.T) {
	procDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal: 4096000 kB\nMemAvailable: 3600000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Synthetic /proc/mounts including real block FSes, octal-escaped space, bind mount, and pseudo/network FSes.
	mountsContent := strings.Join([]string{
		"proc /proc proc rw,nosuid,nodev,noexec 0 0",
		"tmpfs /run tmpfs rw,nosuid 0 0",
		"overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0",
		"10.0.0.5:/export /mnt/nfs nfs4 rw 0 0",
		"/dev/vda1 / ext4 rw,relatime 0 0",
		"/dev/vda1 /var/lib/bind-dup ext4 rw,relatime 0 0",
		"/dev/vdb1 /data xfs rw,noatime 0 0",
		`/dev/nvme0n1p1 /srv/my\040app btrfs rw,relatime 0 0`,
		"/dev/sda2 /mnt/zfs zfs rw 0 0",
	}, "\n") + "\n"

	mountsFile := filepath.Join(procDir, "mounts")
	if err := os.WriteFile(mountsFile, []byte(mountsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	parsed := parseProcMounts(mountsFile)
	wantMounts := []string{"/", "/var/lib/bind-dup", "/data", "/srv/my app", "/mnt/zfs"}
	if !slices.Equal(parsed, wantMounts) {
		t.Fatalf("parseProcMounts = %v, want %v", parsed, wantMounts)
	}

	sc := NewSurvivalCollector("node-proc-mounts", 10*time.Second, nil)
	sc.SetProcRoot(procDir)
	sc.SetProcMountsPath(mountsFile)

	devs := map[string]uint64{
		"/":                 10,
		"/var/lib/bind-dup": 10, // bind mount of / -> must deduplicate via st.Dev
		"/data":             20,
		"/srv/my app":       30,
		"/mnt/zfs":          40,
	}
	sc.SetStatDevFunc(func(path string) (uint64, error) {
		if d, ok := devs[path]; ok {
			return d, nil
		}
		return 0, os.ErrNotExist
	})

	statfsCalls := make(map[string]int)
	stats := map[string]StatfsResult{
		"/":           {TotalBytes: 100 << 30, FreeBytes: 70 << 30, AvailBytes: 70 << 30, InodesTotal: 100000, InodesFree: 90000},
		"/data":       {TotalBytes: 500 << 30, FreeBytes: 15 << 30, AvailBytes: 15 << 30, InodesTotal: 500000, InodesFree: 450000}, // 97% full -> Critical!
		"/srv/my app": {TotalBytes: 200 << 30, FreeBytes: 120 << 30, AvailBytes: 120 << 30, InodesTotal: 200000, InodesFree: 190000},
		"/mnt/zfs":    {TotalBytes: 400 << 30, FreeBytes: 300 << 30, AvailBytes: 300 << 30, InodesTotal: 400000, InodesFree: 390000},
	}
	sc.SetStatfsFunc(func(path string) (StatfsResult, error) {
		statfsCalls[path]++
		if st, ok := stats[path]; ok {
			return st, nil
		}
		return StatfsResult{}, os.ErrNotExist
	})

	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if statfsCalls["/var/lib/bind-dup"] != 0 {
		t.Fatalf("expected bind mount /var/lib/bind-dup sharing st.Dev=10 to be deduplicated, got calls %+v", statfsCalls)
	}
	for _, wantCalled := range []string{"/", "/data", "/srv/my app", "/mnt/zfs"} {
		if statfsCalls[wantCalled] != 1 {
			t.Fatalf("expected 1 statfs call for %q, got %+v", wantCalled, statfsCalls)
		}
	}
	if sc.LatestDiskMount() != "/data" || sc.Latest().DiskPct != 97.0 || sc.Latest().Status != core.SurvivalCritical {
		t.Fatalf("expected /data critical mount (97%%), got mount=%q pct=%.2f status=%s",
			sc.LatestDiskMount(), sc.Latest().DiskPct, sc.Latest().Status)
	}
	if len(sigs) != 1 || sigs[0].RawData["disk_mount"] != "/data" {
		t.Fatalf("expected survival signal for /data, got %+v", sigs)
	}

	// Fallback check: when /proc/mounts has only pseudo-FSes and non-root overlay submounts (empty local block list), fall back to the 6 static paths.
	emptyMounts := filepath.Join(procDir, "mounts-empty")
	if err := os.WriteFile(emptyMounts, []byte("tmpfs /run tmpfs rw 0 0\noverlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scFallback := NewSurvivalCollector("node-fallback", 10*time.Second, nil)
	scFallback.SetProcRoot(procDir)
	scFallback.SetProcMountsPath(emptyMounts)

	var probed []string
	scFallback.SetStatDevFunc(func(path string) (uint64, error) {
		probed = append(probed, path)
		return uint64(len(probed)), nil
	})
	scFallback.SetStatfsFunc(func(path string) (StatfsResult, error) {
		if path == "/var" {
			return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 10 << 30, AvailBytes: 10 << 30, InodesTotal: 10000, InodesFree: 9000}, nil
		}
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 10000, InodesFree: 9000}, nil
	})

	if _, err := scFallback.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(probed, defaultDiskPaths) {
		t.Fatalf("expected fallback to defaultDiskPaths %v, got %v", defaultDiskPaths, probed)
	}
	if scFallback.LatestDiskMount() != "/var" {
		t.Fatalf("expected /var from static fallback, got %q", scFallback.LatestDiskMount())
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

func TestSurvivalGNUDfDiskPctPSIAvg60AndSplitFingerprints(t *testing.T) {
	// 1. GNU df contract: used = Total - Free, pct = used / (used + Avail) * 100.
	best, ok := collectWorstDiskMount(
		[]string{"/"},
		nil,
		func(path string) (StatfsResult, error) {
			// 100 GiB total, 55 GiB Bfree (5 GiB root-reserved), 50 GiB Bavail => used=45 GiB, 45/(45+50)=47.37%
			return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 55 << 30, AvailBytes: 50 << 30}, nil
		},
	)
	if !ok || best.diskPct != 47.37 {
		t.Fatalf("expected GNU df diskPct=47.37, got ok=%v pct=%.2f", ok, best.diskPct)
	}

	// 2. Idle shared-VPS 10s IO PSI spike (low Load1/NProc, low Avg60) stays SurvivalOK.
	idleSpike := core.SurvivalMetrics{
		NodeID:        "hub-de-1",
		MemTotalBytes: 16 << 30,
		MemAvailBytes: 9 << 30,
		DiskPct:       45.5,
		NProc:         6,
		Load1:         0.35,
		PSI: core.PSISet{
			IO: core.PSIStats{SomeAvg10: 45, FullAvg10: 35, SomeAvg60: 8, FullAvg60: 4},
		},
	}
	if got := ComputeSurvivalStatus(idleSpike); got != core.SurvivalOK {
		t.Fatalf("expected idle VPS brief 10s PSI IO spike to stay OK, got %s", got)
	}

	// Sustained Avg60 IO stall triggers pressure/critical.
	sustained := idleSpike
	sustained.PSI.IO.FullAvg60 = 12
	if got := ComputeSurvivalStatus(sustained); got != core.SurvivalPressure {
		t.Fatalf("expected sustained FullAvg60=12 -> pressure, got %s", got)
	}
	sustained.PSI.IO.FullAvg60 = 32
	if got := ComputeSurvivalStatus(sustained); got != core.SurvivalCritical {
		t.Fatalf("expected sustained FullAvg60=32 -> critical, got %s", got)
	}

	// 3. Split fingerprints per resource: concurrent critical Disk + critical OOM get distinct
	// fingerprints (survival:<node>:disk:<mount> vs survival:<node>:oom) so Disk critical NEVER suppresses OOM!
	mgr := NewManager(nil, nil, 10*time.Minute)
	diskCrit := buildSurvivalSignals(core.SurvivalMetrics{
		NodeID:  "hub-de-1",
		Status:  core.SurvivalCritical,
		DiskPct: 96,
	}, "/var")
	if len(diskCrit) != 1 || diskCrit[0].Fingerprint != "survival:hub-de-1:disk:/var" {
		t.Fatalf("expected disk fingerprint survival:hub-de-1:disk:/var, got %+v", diskCrit)
	}
	if !mgr.Accept(context.Background(), diskCrit[0]) {
		t.Fatalf("expected initial disk critical accepted")
	}

	bothCrit := buildSurvivalSignals(core.SurvivalMetrics{
		NodeID:         "hub-de-1",
		Status:         core.SurvivalCritical,
		DiskPct:        96,
		OOMKillsRecent: 2,
	}, "/var")
	var gotOOM, gotDisk bool
	for _, s := range bothCrit {
		switch s.Fingerprint {
		case "survival:hub-de-1:oom":
			gotOOM = true
			if !mgr.Accept(context.Background(), s) {
				t.Fatalf("CRITICAL BUG: OOM critical suppressed while Disk critical is already open!")
			}
		case "survival:hub-de-1:disk:/var":
			gotDisk = true
			if mgr.Accept(context.Background(), s) {
				t.Fatalf("expected duplicate unchanged Disk critical to remain deduplicated")
			}
		}
	}
	if !gotOOM || !gotDisk {
		t.Fatalf("expected both :oom and :disk:/var signals, got %+v", bothCrit)
	}
}

func TestParseProcMountsSkipsVfatBootEFISnap(t *testing.T) {
	mounts := strings.Join([]string{
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"/dev/sda2 /boot ext4 rw,relatime 0 0",
		"/dev/sda3 /boot/efi vfat rw,relatime 0 0",
		"/dev/sda4 /mnt/usb vfat rw,relatime 0 0",
		"/dev/loop0 /snap/core22/123 squashfs ro 0 0",
	}, "\n") + "\n"
	p := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(p, []byte(mounts), 0o644); err != nil {
		t.Fatal(err)
	}
	got := parseProcMounts(p)
	want := []string{"/", "/boot"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseProcMounts = %v, want %v", got, want)
	}
}

func TestSurvivalHysteresisAndInstantCritical(t *testing.T) {
	sc := NewSurvivalCollector("n1", time.Second, nil)
	procRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(procRoot, "pressure"), 0o755)
	_ = os.WriteFile(filepath.Join(procRoot, "meminfo"), []byte("MemTotal: 1000000 kB\nMemAvailable: 500000 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "loadavg"), []byte("0.20 0.10 0.10 1/100 123\n"), 0o644)
	sc.SetProcRoot(procRoot)
	sc.SetInitialCPUDelay(0)
	sc.SetDiskPaths([]string{"/"})
	sc.SetStatDevFunc(func(string) (uint64, error) { return 1, nil })

	// 88% disk = Pressure (non-instant-critical). Must suppress samples 1 and 2, emit on sample 3.
	sc.SetStatfsFunc(func(string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 12 << 30, AvailBytes: 12 << 30, InodesTotal: 100000, InodesFree: 90000}, nil
	})
	for i := 1; i <= 2; i++ {
		sigs, err := sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 0 {
			t.Fatalf("sample %d: expected transient Pressure suppressed by hysteresis, got %+v", i, sigs)
		}
	}
	sigs3, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs3) != 1 {
		t.Fatalf("sample 3: expected sustained Pressure signal emitted, got %+v", sigs3)
	}

	// Fresh collector with 96% disk (instant critical) must emit on sample 1.
	sc2 := NewSurvivalCollector("n1", time.Second, nil)
	sc2.SetProcRoot(procRoot)
	sc2.SetInitialCPUDelay(0)
	sc2.SetDiskPaths([]string{"/"})
	sc2.SetStatDevFunc(func(string) (uint64, error) { return 1, nil })
	sc2.SetStatfsFunc(func(string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 4 << 30, AvailBytes: 4 << 30, InodesTotal: 100000, InodesFree: 90000}, nil
	})
	critSigs, err := sc2.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(critSigs) != 1 || critSigs[0].Severity != core.SeverityCritical {
		t.Fatalf("expected instant critical signal on sample 1 for 96%% disk, got %+v", critSigs)
	}
}

func TestV050L4TCPSYNFloodSurvivalAndUrgentManager(t *testing.T) {
	t.Run("survival_syn_recv_and_listen_drops_delta_thresholds", func(t *testing.T) {
		procRoot := t.TempDir()
		netDir := filepath.Join(procRoot, "net")
		if err := os.MkdirAll(netDir, 0o755); err != nil {
			t.Fatal(err)
		}
		// Healthy baseline host metrics so m.Status == core.SurvivalOK.
		_ = os.WriteFile(filepath.Join(procRoot, "loadavg"), []byte("0.10 0.10 0.10 1/100 100\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procRoot, "meminfo"), []byte("MemTotal: 8388608 kB\nMemAvailable: 6291456 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procRoot, "vmstat"), []byte("pswpin 0\npswpout 0\noom_kill 0\n"), 0o644)

		writeTCP := func(name string, synRecvCount, estabCount int) {
			var b strings.Builder
			b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
			row := 0
			for i := 0; i < synRecvCount; i++ {
				fmt.Fprintf(&b, "%4d: 00000000:0050 01020304:%04X 03 00000000:00000000 01:00000019 00000000     0        0 0\n", row, 10000+i)
				row++
			}
			for i := 0; i < estabCount; i++ {
				fmt.Fprintf(&b, "%4d: 00000000:0050 01020304:%04X 01 00000000:00000000 00:00000000 00000000     0        0 0\n", row, 20000+i)
				row++
			}
			if err := os.WriteFile(filepath.Join(netDir, name), []byte(b.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeNetstat := func(listenOverflows, listenDrops uint64) {
			content := fmt.Sprintf(
				"TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPHPHits\n"+
					"TcpExt: 0 %d %d 42\n"+
					"IpExt: InNoRoutes\n"+
					"IpExt: 0\n",
				listenOverflows, listenDrops,
			)
			if err := os.WriteFile(filepath.Join(netDir, "netstat"), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		sc := NewSurvivalCollector("hub-de-1", 10*time.Second, nil)
		sc.SetProcRoot(procRoot)
		sc.SetDiskPaths([]string{"/"})
		sc.SetStatDevFunc(func(string) (uint64, error) { return 1, nil })
		sc.SetStatfsFunc(func(string) (StatfsResult, error) {
			return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 100000, InodesFree: 90000}, nil
		})

		// Poll 1: baseline netstat (boot-time ListenDrops=1000) + low SYN_RECV=10 -> ZERO signals!
		writeTCP("tcp", 10, 50)
		writeTCP("tcp6", 0, 10)
		writeNetstat(500, 1000)
		sigs, err := sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 0 {
			t.Fatalf("expected 0 signals on baseline poll, got %+v", sigs)
		}

		// Snapshot() MUST NOT swallow the ListenDrops delta before the next Collect()!
		writeNetstat(560, 1150)
		if _, err := sc.Snapshot(context.Background()); err != nil {
			t.Fatal(err)
		}

		// Poll 2: SYN_RECV=10, ListenDrops delta=+150 (>=100) without SyncookiesSent spike -> SeverityWarn survival:hub-de-1:listen_drops!
		sigs, err = sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 1 || sigs[0].Fingerprint != "survival:hub-de-1:listen_drops" || sigs[0].Severity != core.SeverityWarn || sigs[0].ForceImmediate {
			t.Fatalf("expected SeverityWarn listen_drops (non-ForceImmediate) on ListenDrops=+150 with low SYN_RECV, got %+v", sigs)
		}
		if sigs[0].Title != "TCP listen queue drops on hub-de-1 (ListenDrops=+150, ListenOverflows=+60, SYN_RECV=10)" {
			t.Fatalf("unexpected listen_drops title: %q", sigs[0].Title)
		}
		if sigs[0].RawData["listen_drops_delta"] != uint64(150) || sigs[0].RawData["listen_overflows_delta"] != uint64(60) {
			t.Fatalf("unexpected netstat deltas in RawData: %+v", sigs[0].RawData)
		}

		// Poll 3: SYN_RECV=130 across tcp(80)+tcp6(50) with small ListenDrops delta=+10 -> SeverityHigh!
		writeTCP("tcp", 80, 20)
		writeTCP("tcp6", 50, 10)
		writeNetstat(565, 1160)
		sigs, err = sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 1 || sigs[0].Fingerprint != "survival:hub-de-1:syn_flood" || sigs[0].Severity != core.SeverityHigh {
			t.Fatalf("expected SeverityHigh on SYN_RECV=130, ListenDrops=+10, got %+v", sigs)
		}

		// Poll 4: SYN_RECV=130 AND ListenDrops delta=+60 (>=50) -> SeverityCritical + ForceImmediate=true!
		writeNetstat(600, 1220)
		sigs, err = sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 1 || sigs[0].Fingerprint != "survival:hub-de-1:syn_flood" || sigs[0].Severity != core.SeverityCritical || !sigs[0].ForceImmediate {
			t.Fatalf("expected SeverityCritical + ForceImmediate on SYN_RECV=130 & ListenDrops=+60, got %+v", sigs)
		}
		if sigs[0].Title != "TCP SYN flood on hub-de-1 (SYN_RECV=130, ListenDrops=+60)" {
			t.Fatalf("unexpected critical title: %q", sigs[0].Title)
		}

		// Poll 5: SYN_RECV=512 with ListenDrops delta=0 -> SeverityCritical + ForceImmediate=true!
		writeTCP("tcp", 400, 10)
		writeTCP("tcp6", 112, 10)
		sigs, err = sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 1 || sigs[0].Severity != core.SeverityCritical || !sigs[0].ForceImmediate || sigs[0].RawData["syn_recv"] != 512 {
			t.Fatalf("expected SeverityCritical + ForceImmediate on SYN_RECV=512, got %+v", sigs)
		}

		// Poll 6: monotonic reset (ListenDrops drops from 1220 to 10) + low SYN_RECV=5 -> ZERO signals (no underflow!).
		writeTCP("tcp", 5, 10)
		writeTCP("tcp6", 0, 10)
		writeNetstat(5, 10)
		sigs, err = sc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != 0 {
			t.Fatalf("expected 0 signals after counter reset and low SYN_RECV, got %+v", sigs)
		}
	})

	t.Run("manager_urgent_force_immediate_includes_http_flood_and_syn_flood", func(t *testing.T) {
		for _, fp := range []string{
			"http_flood:hub-de-1:198.51.100.42",
			"http_flood:hub-de-1:global",
			"survival:hub-de-1:syn_flood",
			"syn_flood:hub-de-1",
		} {
			if !isUrgentForceImmediateSignal(core.Signal{Fingerprint: fp, ForceImmediate: true}) {
				t.Errorf("isUrgentForceImmediateSignal(%q, ForceImmediate=true) = false, want true", fp)
			}
			if isUrgentForceImmediateSignal(core.Signal{Fingerprint: fp, ForceImmediate: false}) {
				t.Errorf("isUrgentForceImmediateSignal(%q, ForceImmediate=false) = true, want false", fp)
			}
		}
	})
}

func TestV051SurvivalListenDropsVsSYNFlood(t *testing.T) {
	ts := time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC)

	t.Run("ordinary_listen_drops_with_zero_syn_recv_emits_listen_drops_not_syn_flood", func(t *testing.T) {
		sig := buildSurvivalSYNFloodSignal("edge-1", ts, survivalSYNFloodStats{
			synRecv:              0,
			listenDropsDelta:     150,
			listenOverflowsDelta: 150,
			syncookiesSentDelta:  0,
			listenDropsTotal:     500,
			listenOverflowsTotal: 500,
		})
		if sig == nil || sig.Fingerprint != "survival:edge-1:listen_drops" || sig.Severity != core.SeverityWarn || sig.ForceImmediate {
			t.Fatalf("expected SeverityWarn listen_drops (non-ForceImmediate), got %+v", sig)
		}
		if sig.RawData["resource"] != "listen_drops" {
			t.Fatalf("resource = %v, want listen_drops", sig.RawData["resource"])
		}

		// Severe backlog (>= 500) upgrades to SeverityHigh listen_drops (still not ForceImmediate syn_flood).
		sevSig := buildSurvivalSYNFloodSignal("edge-1", ts, survivalSYNFloodStats{
			synRecv:          0,
			listenDropsDelta: 600,
		})
		if sevSig == nil || sevSig.Fingerprint != "survival:edge-1:listen_drops" || sevSig.Severity != core.SeverityHigh || sevSig.ForceImmediate {
			t.Fatalf("expected SeverityHigh listen_drops on >=500 delta, got %+v", sevSig)
		}
	})

	t.Run("syncookies_spike_with_listen_drops_promotes_to_syn_flood", func(t *testing.T) {
		sig := buildSurvivalSYNFloodSignal("edge-1", ts, survivalSYNFloodStats{
			synRecv:             10,
			listenDropsDelta:    120,
			syncookiesSentDelta: 60,
			syncookiesSentTotal: 60,
		})
		if sig == nil || sig.Fingerprint != "survival:edge-1:syn_flood" || sig.Severity != core.SeverityHigh {
			t.Fatalf("expected SeverityHigh syn_flood when SyncookiesSent=+60 & ListenDrops=+120, got %+v", sig)
		}
		if sig.RawData["syncookies_sent_delta"] != uint64(60) {
			t.Fatalf("expected syncookies_sent_delta=60 in RawData, got %+v", sig.RawData)
		}
	})
}

func TestSurvivalMemAvailableZeroSnapshotRedactionROMountsAndNOHZ(t *testing.T) {
	procRoot := t.TempDir()
	// 1. MemAvailable: 0 kB with huge Shmem/Cached MUST stay 0 (never overwritten by MemFree+Buffers+Cached!).
	meminfo := strings.Join([]string{
		"MemTotal:        4194304 kB",
		"MemFree:           40960 kB",
		"MemAvailable:          0 kB",
		"Buffers:           10240 kB",
		"Cached:          3584000 kB",
		"Shmem:           3481600 kB",
	}, "\n") + "\n"
	_ = os.WriteFile(filepath.Join(procRoot, "meminfo"), []byte(meminfo), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "vmstat"), []byte("pswpin 100\npswpout 200\noom_kill 5\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "stat"), []byte("cpu  100 0 50 800 50 0 0 10 0 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "loadavg"), []byte("0.10 0.10 0.10 1/50 100\n"), 0o644)

	// Synthetic process with CLI secret + starttime.
	pidDir := filepath.Join(procRoot, "12345")
	_ = os.MkdirAll(pidDir, 0o755)
	_ = os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\tcurl\nVmRSS:\t20480 kB\nUid:\t0\t0\t0\t0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("curl\x00-H\x00Authorization: Bearer sk-super-secret-token-1234567890abcdef\x00https://example.com\x00"), 0o644)
	// fields after ") ": state(0) .. utime(11)=500 stime(12)=100 .. starttime(19)=9000
	_ = os.WriteFile(filepath.Join(pidDir, "stat"), []byte("12345 (curl) S 1 1 1 0 -1 0 0 0 0 0 500 100 0 0 20 0 1 0 9000 0 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "io"), []byte("read_bytes: 1000\nwrite_bytes: 2000\n"), 0o644)

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sc := NewSurvivalCollector("node-surv", 10*time.Second, nil)
	sc.SetProcRoot(procRoot)
	sc.SetNowFunc(func() time.Time { return now })
	sc.SetDiskPaths([]string{"/"})
	sc.SetStatDevFunc(func(string) (uint64, error) { return 1, nil })
	sc.SetStatfsFunc(func(string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 10000, InodesFree: 9000}, nil
	})

	// Pass 1: MemAvailable == 0 kB -> instant critical (bypasses hysteresis!) + redacted cmdline!
	sigs1, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m1 := sc.Latest()
	if m1.MemAvailBytes != 0 {
		t.Fatalf("CRITICAL BUG: MemAvailable: 0 kB was overwritten to %d bytes!", m1.MemAvailBytes)
	}
	if m1.Status != core.SurvivalCritical {
		t.Fatalf("expected SurvivalCritical on MemAvailable=0 kB, got %s", m1.Status)
	}
	if len(sigs1) == 0 || sigs1[0].Fingerprint != "survival:node-surv:mem" {
		t.Fatalf("expected instant critical survival:node-surv:mem signal bypassing hysteresis, got %+v", sigs1)
	}
	if len(m1.TopMem) == 0 || strings.Contains(m1.TopMem[0].Cmdline, "sk-super-secret-token") {
		t.Fatalf("expected ProcessUsage.Cmdline redacted, got %+v", m1.TopMem)
	}

	// 2. Snapshot(ctx) MUST NOT swallow /proc/vmstat OOM kill deltas before the next Collect!
	_ = os.WriteFile(filepath.Join(procRoot, "vmstat"), []byte("pswpin 100\npswpout 200\noom_kill 7\n"), 0o644)
	now = now.Add(5 * time.Second)
	snap, err := sc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.OOMKillsRecent != 2 {
		t.Fatalf("expected Snapshot to observe OOM delta=2, got %d", snap.OOMKillsRecent)
	}
	// Now Collect runs 5s later: it MUST STILL see OOM delta=2 and emit survival:node-surv:oom!
	now = now.Add(5 * time.Second)
	sigs2, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sc.Latest().OOMKillsRecent != 2 {
		t.Fatalf("Snapshot swallowed OOM delta! Collect got OOMKillsRecent=%d, want 2", sc.Latest().OOMKillsRecent)
	}
	sawOOM := false
	for _, s := range sigs2 {
		if s.Fingerprint == "survival:node-surv:oom" && s.Severity == core.SeverityCritical && s.ForceImmediate {
			sawOOM = true
		}
	}
	if !sawOOM {
		t.Fatalf("expected survival:node-surv:oom signal after Snapshot, got %+v", sigs2)
	}

	// 3. NO_HZ /proc/stat counter regression (iowait regresses by 5 while steal advances 5 + user 1):
	// per-field delta clamping ensures dt = 1+5 = 6 (NOT 1), so StealPct <= 83.33% (NOT false 100%).
	prevCPU := cpuTotals{
		total: 1000, idle: 800, iowait: 50, steal: 10,
		fields: [8]uint64{100, 0, 40, 800, 50, 0, 0, 10}, hasFields: true,
	}
	curCPU := cpuTotals{
		total: 1001, idle: 800, iowait: 45, steal: 15, // iowait regressed -5, user +1, steal +5 -> raw total delta=1!
		fields: [8]uint64{101, 0, 40, 800, 45, 0, 0, 15}, hasFields: true,
	}
	cpuPct, ioPct, stealPct, ok := computeCPUPercentages(prevCPU, curCPU)
	if !ok || ioPct != 0 || stealPct >= 90 || cpuPct != 100 {
		t.Fatalf("unexpected NO_HZ CPU percentages: ok=%v cpu=%.2f io=%.2f steal=%.2f", ok, cpuPct, ioPct, stealPct)
	}

	// 4. parseProcMounts skips "ro" mounts and non-directory file bind mounts.
	roDir := t.TempDir()
	fileBind := filepath.Join(roDir, "resolv.conf")
	_ = os.WriteFile(fileBind, []byte("nameserver 1.1.1.1\n"), 0o644)
	mountsFile := filepath.Join(roDir, "mounts")
	mountsText := strings.Join([]string{
		"/dev/vda1 / ext4 rw,relatime 0 0",
		"/dev/loop1 /mnt/ro-img ext4 ro,relatime 0 0",
		"/dev/vda1 " + fileBind + " ext4 rw,relatime 0 0",
		"/dev/vdb1 /var/lib/postgresql xfs rw,noatime 0 0",
	}, "\n") + "\n"
	_ = os.WriteFile(mountsFile, []byte(mountsText), 0o644)
	gotMounts := parseProcMounts(mountsFile)
	if slices.Contains(gotMounts, "/mnt/ro-img") {
		t.Fatalf("expected read-only mount /mnt/ro-img skipped, got %v", gotMounts)
	}
	if slices.Contains(gotMounts, fileBind) {
		t.Fatalf("expected non-dir file bind mount %s skipped, got %v", fileBind, gotMounts)
	}
	if !slices.Contains(gotMounts, "/") || !slices.Contains(gotMounts, "/var/lib/postgresql") {
		t.Fatalf("expected writable / and /var/lib/postgresql kept, got %v", gotMounts)
	}

	// 5. PID reuse with different starttime must not produce bogus delta from old PID sample.
	_ = os.WriteFile(filepath.Join(pidDir, "stat"), []byte("12345 (curl) S 1 1 1 0 -1 0 0 0 0 0 90000 1000 0 0 20 0 1 0 99999 0 0\n"), 0o644)
	now = now.Add(10 * time.Second)
	_, _ = sc.Collect(context.Background())
	for _, p := range sc.Latest().TopCPU {
		if p.PID == 12345 && p.CPUPct != 0 {
			t.Fatalf("expected 0 CPU delta on PID reuse with new starttime, got %.2f%%", p.CPUPct)
		}
	}
}

type fakeBus struct {
	mu     sync.Mutex
	events []core.BusEvent
}

func (b *fakeBus) Publish(ev core.BusEvent) {
	b.mu.Lock()
	b.events = append(b.events, ev)
	b.mu.Unlock()
}

func (b *fakeBus) Subscribe(_ int) (<-chan core.BusEvent, func()) {
	ch := make(chan core.BusEvent)
	return ch, func() { close(ch) }
}

type panickingCollector struct{}

func (p panickingCollector) Name() string            { return "panicker" }
func (p panickingCollector) Interval() time.Duration { return time.Second }
func (p panickingCollector) Collect(context.Context) ([]core.Signal, error) {
	panic("boom-collector")
}

func TestManagerRedactionRecoveryClearFingerprintAndUrgentPrefixes(t *testing.T) {
	bus := &fakeBus{}
	mgr := NewManager(nil, bus, 10*time.Minute)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return now }

	// 1. Redact Title and RawData before publishing to EventBus (SSE).
	sig := core.Signal{
		Source:      "survival",
		NodeID:      "n1",
		Fingerprint: "survival:n1:mem",
		Title:       "Alert token=sk-live-secret-1234567890abcdef1234567890",
		Severity:    core.SeverityHigh,
		RawData: map[string]any{
			"detail": "postgres://admin:supersecretpw@10.0.0.5:5432/vigil",
		},
	}
	if !mgr.Accept(context.Background(), sig) {
		t.Fatal("expected signal accepted")
	}
	if len(bus.events) != 1 {
		t.Fatalf("expected 1 bus event, got %d", len(bus.events))
	}
	pubSig := bus.events[0].Payload.(core.Signal)
	if strings.Contains(pubSig.Title, "sk-live-secret") {
		t.Fatalf("expected Title redacted before EventBus.Publish, got %q", pubSig.Title)
	}
	if strings.Contains(pubSig.RawData["detail"].(string), "supersecretpw") {
		t.Fatalf("expected RawData redacted before EventBus.Publish, got %+v", pubSig.RawData)
	}

	// 2. ClearFingerprintPrefix clears cached entries.
	mgr.ClearFingerprintPrefix("survival:n1:")
	if !mgr.Accept(context.Background(), sig) {
		t.Fatal("expected signal accepted after ClearFingerprintPrefix")
	}

	// 3. Urgent ForceImmediate prefixes include open_proxy:, unauth_redis:, unauth_docker:, persistence:, survival:...:oom.
	for _, fp := range []string{
		"open_proxy:n1:8080",
		"unauth_redis:n1:6379",
		"unauth_docker:n1:2375",
		"persistence:n1:persistence_drift:/etc/crontab",
		"survival:n1:oom",
	} {
		if !isUrgentForceImmediateSignal(core.Signal{Fingerprint: fp, ForceImmediate: true}) {
			t.Errorf("expected isUrgentForceImmediateSignal(%q) = true", fp)
		}
	}

	// 4. vuln: summary digest changes bypass 6h dedup!
	v1 := core.Signal{
		Source:      "vulns",
		NodeID:      "n1",
		Fingerprint: "vuln:n1:summary:critical",
		Severity:    core.SeverityCritical,
		RawData:     map[string]any{"count": 2, "digest": "aaaa1111bbbb2222"},
	}
	v2 := core.Signal{
		Source:      "vulns",
		NodeID:      "n1",
		Fingerprint: "vuln:n1:summary:critical",
		Severity:    core.SeverityCritical,
		RawData:     map[string]any{"count": 3, "digest": "cccc3333dddd4444"},
	}
	if !mgr.Accept(context.Background(), v1) {
		t.Fatal("expected initial vuln summary accepted")
	}
	if mgr.Accept(context.Background(), v1) {
		t.Fatal("expected identical vuln summary suppressed")
	}
	if !mgr.Accept(context.Background(), v2) {
		t.Fatal("expected changed vuln summary digest to bypass 6h dedup")
	}

	// 5. Collector panic recovery in CollectOnce.
	mgr.Register(panickingCollector{})
	_ = mgr.CollectOnce(context.Background())
}
