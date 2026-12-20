package collector

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestProbeHTTPExposureDetectsHTTPSServer(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DATABASE_URL=postgres://user:pass@localhost/app\n"))
		case "/admin":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><title>Admin Dashboard</title><body>Welcome to the Admin Panel</body></html>"))
		case "/":
			if orig := r.Header.Get("Origin"); orig != "" {
				w.Header().Set("Access-Control-Allow-Origin", orig)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><head><title>Index of /</title></head><body><a href=\"backup.tar.gz\">backup.tar.gz</a></body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatalf("split host/port from %s: %v", ts.URL, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}

	findings := ProbeHTTPExposure(context.Background(), host, port)
	joined := strings.Join(findings, " | ")
	for _, want := range []string{
		"exposed /.env (HTTPS 200)",
		"exposed unauthenticated /admin (HTTPS 200)",
		"exposed directory listing on / (HTTPS 200)",
		"reflected CORS Origin with Allow-Credentials: true",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected HTTPS exposure finding %q, got %v", want, findings)
		}
	}

	// Verify a login-gated /admin over HTTPS does NOT false-positive.
	gated := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><title>Admin Panel Login</title><form><input type="password" name="pw"></form></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gated.Close()

	gHost, gPortStr, _ := net.SplitHostPort(strings.TrimPrefix(gated.URL, "https://"))
	gPort, _ := strconv.Atoi(gPortStr)
	gatedFindings := ProbeHTTPExposure(context.Background(), gHost, gPort)
	if len(gatedFindings) != 0 {
		t.Fatalf("expected 0 findings for password-gated /admin over HTTPS, got %v", gatedFindings)
	}

	// Verify known TLS port helper covers 443, 8443, 4443, 9443.
	for _, p := range []int{443, 8443, 4443, 9443} {
		if !isKnownTLSPort(p) {
			t.Errorf("expected port %d to be classified as known TLS port", p)
		}
	}
	if isKnownTLSPort(80) || isKnownTLSPort(8080) {
		t.Errorf("did not expect port 80/8080 to be classified as known TLS port")
	}
}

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
