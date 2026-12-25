package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestVulnSeverityInfoAndOSVStubDrop(t *testing.T) {
	if got := vulnSeverity(core.VulnFinding{CVSS: 0, Exposed: false}); got != core.SeverityInfo {
		t.Fatalf("vulnSeverity(local CVSS 0) = %s, want info", got)
	}
	if got := vulnSeverity(core.VulnFinding{CVSS: 3.1, Exposed: false}); got != core.SeverityInfo {
		t.Fatalf("vulnSeverity(local CVSS 3.1) = %s, want info", got)
	}
	if got := vulnSeverity(core.VulnFinding{CVSS: 3.1, Exposed: true}); got != core.SeverityWarn {
		t.Fatalf("vulnSeverity(exposed CVSS 3.1) = %s, want warn", got)
	}

	// Build maxVulnDetailFetch+2 local non-KEV/non-exposed/no-service stubs plus 1 exposed stub.
	// Poll 1 enriches at most maxVulnDetailFetch stubs; unenriched local stubs must be dropped.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/querybatch") {
			var req struct {
				Queries []any `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]any, len(req.Queries))
			for i := range req.Queries {
				results[i] = map[string]any{
					"vulns": []any{
						map[string]any{"id": "UBUNTU-CVE-2026-" + pad4(i+1)},
					},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      id,
			"summary": "Enriched advisory " + id,
			"severity": []any{
				map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
			},
		})
	}))
	defer srv.Close()

	pkgs := make([]PackageRef, 0, maxVulnDetailFetch+3)
	for i := 0; i < maxVulnDetailFetch+2; i++ {
		pkgs = append(pkgs, PackageRef{Name: "local-" + pad4(i), Version: "1.0", Ecosystem: "Ubuntu:22.04:LTS"})
	}
	pkgs = append(pkgs, PackageRef{Name: "exposed-svc", Version: "1.0", Ecosystem: "Ubuntu:22.04:LTS", Exposed: true})

	vc := NewVulnsCollector("n1", time.Hour, filepath.Join(t.TempDir(), "cache.json"))
	vc.SetEndpoints(srv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vc)

	findings, err := vc.QueryOSVBatch(context.Background(), pkgs, nil)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	if len(findings) != maxVulnDetailFetch {
		t.Fatalf("expected unenriched local stubs dropped (len=%d), got %d", maxVulnDetailFetch, len(findings))
	}
	foundExposed := false
	for _, f := range findings {
		if f.Pkg == "exposed-svc" {
			foundExposed = true
		}
	}
	if !foundExposed {
		t.Fatalf("expected exposed package retained in findings")
	}
}

func pad4(n int) string {
	s := "0000" + strings.TrimSpace(itoa(n))
	return s[len(s)-4:]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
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
