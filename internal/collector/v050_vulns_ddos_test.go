package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestV050KernelCVERunningVersionMatching(t *testing.T) {
	t.Run("extractKernelABIPrefix", func(t *testing.T) {
		cases := []struct {
			release string
			want    string
		}{
			{"5.4.0-216-generic", "5.4.0-216"},
			{"5.15.0-164-generic", "5.15.0-164"},
			{"6.1.0-28-amd64", "6.1.0-28"},
			{"6.1.0-28-cloud-amd64", "6.1.0-28"},
			{"6.1.0-0.deb11.21-amd64", "6.1.0-0.deb11.21"},
			{"6.8.0-1018-aws", "6.8.0-1018"},
			{"5.14.0-427.37.1.el9_4.x86_64", "5.14.0-427.37.1.el9_4"},
			{"6.1.109-118.189.amzn2023.aarch64", "6.1.109-118.189.amzn2023"},
			{"5.14.21-150500.55.83-default", "5.14.21-150500.55.83"},
			{"6.6.58-0-lts", "6.6.58-0"},
			{"6.8.0", "6.8.0"},
			{"", ""},
		}
		for _, tc := range cases {
			if got := extractKernelABIPrefix(tc.release); got != tc.want {
				t.Errorf("extractKernelABIPrefix(%q) = %q, want %q", tc.release, got, tc.want)
			}
		}
	})

	t.Run("dpkg_hub_de_1_regression_drops_unbooted_kernel_and_prevents_source_downgrade", func(t *testing.T) {
		origFn := runningKernelReleaseFn
		runningKernelReleaseFn = func() string { return "5.4.0-216-generic" }
		t.Cleanup(func() { runningKernelReleaseFn = origFn })

		raw := strings.Join([]string{
			// Old unbooted kernel packages (MUST ALL be skipped!)
			"ii\tlinux-image-5.4.0-169-generic\t5.4.0-169.187\tlinux\t5.4.0-169.187",
			"ii\tlinux-modules-5.4.0-169-generic\t5.4.0-169.187\tlinux\t5.4.0-169.187",
			"ii\tlinux-headers-5.4.0-169\t5.4.0-169.187\tlinux\t5.4.0-169.187",
			"ii\tlinux-image-signed-5.4.0-169-generic\t5.4.0-169.187\tlinux-signed\t5.4.0-169.187",
			// Live running kernel packages (MUST be kept, picking highest version if multiple match!)
			"ii\tlinux-image-5.4.0-216-generic\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-modules-5.4.0-216-generic\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-headers-5.4.0-216\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-image-signed-5.4.0-216-generic\t5.4.0-216.236\tlinux-signed\t5.4.0-216.236",
			// Conflicting flavor at same ABI (lowlatency != generic -> skipped!)
			"ii\tlinux-image-5.4.0-216-lowlatency\t5.4.0-216.236\tlinux-lowlatency\t5.4.0-216.236",
			// Non-kernel package with linux- prefix (MUST NOT be skipped!)
			"ii\tlinux-firmware\t1.187.39\tlinux-firmware\t1.187.39",
			// Non-kernel source with orphaned older binary before AND after newer binary: MUST keep highest!
			"ii\tfoo-legacy-bin\t1.2.3-1ubuntu1\tfoo\t1.2.3-1ubuntu1",
			"ii\tfoo-main-bin\t1.2.3-1ubuntu4\tfoo\t1.2.3-1ubuntu4",
			"ii\tbar-main-bin\t2.0-2\tbar\t2.0-2",
			"ii\tbar-orphan-bin\t2.0-1\tbar\t2.0-1",
		}, "\n") + "\n"

		var emitted []PackageRef
		parseDPKGQueryOutput([]byte(raw), "Ubuntu:20.04:LTS", nil, func(p PackageRef) {
			emitted = append(emitted, p)
		})

		versionsByName := make(map[string][]string)
		for _, p := range emitted {
			versionsByName[p.Name] = append(versionsByName[p.Name], p.Version)
		}

		if got := versionsByName["linux"]; len(got) != 1 || got[0] != "5.4.0-216.236" {
			t.Fatalf("expected ONLY linux@5.4.0-216.236 (ZERO 5.4.0-169.187), got %v", got)
		}
		if got := versionsByName["linux-signed"]; len(got) != 1 || got[0] != "5.4.0-216.236" {
			t.Fatalf("expected ONLY linux-signed@5.4.0-216.236, got %v", got)
		}
		if got := versionsByName["linux-lowlatency"]; len(got) != 0 {
			t.Fatalf("expected conflicting flavor linux-lowlatency skipped, got %v", got)
		}
		if got := versionsByName["linux-firmware"]; len(got) != 1 || got[0] != "1.187.39" {
			t.Fatalf("expected non-kernel linux-firmware preserved, got %v", got)
		}
		if got := versionsByName["foo"]; len(got) != 1 || got[0] != "1.2.3-1ubuntu4" {
			t.Fatalf("expected highest version for source foo, got %v", got)
		}
		if got := versionsByName["bar"]; len(got) != 1 || got[0] != "2.0-2" {
			t.Fatalf("expected orphaned older binary never downgrades bar, got %v", got)
		}
	})

	t.Run("dpkg_abi_boundary_hwe_debian_and_highest_matching_version", func(t *testing.T) {
		origFn := runningKernelReleaseFn
		t.Cleanup(func() { runningKernelReleaseFn = origFn })

		// 1. Numeric boundary check: ABI "5.4.0-21" MUST NOT match "5.4.0-216"!
		runningKernelReleaseFn = func() string { return "5.4.0-21-generic" }
		rawBoundary := strings.Join([]string{
			"ii\tlinux-image-5.4.0-216-generic\t5.4.0-216.236\tlinux\t5.4.0-216.236",
			"ii\tlinux-image-5.4.0-21-generic\t5.4.0-21.25\tlinux\t5.4.0-21.25",
			"ii\tlinux-modules-5.4.0-21-generic\t5.4.0-21.26\tlinux\t5.4.0-21.26",
		}, "\n") + "\n"
		var bEmitted []PackageRef
		parseDPKGQueryOutput([]byte(rawBoundary), "Ubuntu:20.04:LTS", nil, func(p PackageRef) {
			bEmitted = append(bEmitted, p)
		})
		if len(bEmitted) != 1 || bEmitted[0].Name != "linux" || bEmitted[0].Version != "5.4.0-21.26" {
			t.Fatalf("expected boundary-safe match keeping highest 5.4.0-21.26, got %+v", bEmitted)
		}

		// 2. Debian 12 where ABI 6.1.0-28 is in binary name while version is upstream point 6.1.119-1.
		runningKernelReleaseFn = func() string { return "6.1.0-28-amd64" }
		rawDebian := strings.Join([]string{
			"ii\tlinux-image-6.1.0-25-amd64\t6.1.106-3\tlinux-signed-amd64\t6.1.106+1",
			"ii\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64\t6.1.119+1",
			"ii\tlinux-headers-6.1.0-25-common\t6.1.106-3\tlinux\t6.1.106-3",
			"ii\tlinux-headers-6.1.0-28-common\t6.1.119-1\tlinux\t6.1.119-1",
		}, "\n") + "\n"
		debByName := make(map[string]PackageRef)
		parseDPKGQueryOutput([]byte(rawDebian), "Debian:12", nil, func(p PackageRef) {
			debByName[p.Name] = p
		})
		if debByName["linux-signed-amd64"].Version != "6.1.119+1" {
			t.Fatalf("expected Debian linux-signed-amd64@6.1.119+1, got %+v", debByName)
		}
		if debByName["linux"].Version != "6.1.119-1" {
			t.Fatalf("expected Debian linux@6.1.119-1, got %+v", debByName)
		}

		// 3. Ubuntu HWE 6.8 running while stale GA 5.15 linux-image & linux-libc-dev remain installed.
		runningKernelReleaseFn = func() string { return "6.8.0-49-generic" }
		rawHWE := strings.Join([]string{
			"ii\tlinux-image-5.15.0-91-generic\t5.15.0-91.101\tlinux\t5.15.0-91.101",
			"ii\tlinux-libc-dev\t5.15.0-126.136\tlinux\t5.15.0-126.136",
			"ii\tlinux-image-6.8.0-49-generic\t6.8.0-49.49~22.04.1\tlinux-hwe-6.8\t6.8.0-49.49~22.04.1",
		}, "\n") + "\n"
		var hweEmitted []PackageRef
		parseDPKGQueryOutput([]byte(rawHWE), "Ubuntu:22.04:LTS", nil, func(p PackageRef) {
			hweEmitted = append(hweEmitted, p)
		})
		if len(hweEmitted) != 1 || hweEmitted[0].Name != "linux-hwe-6.8" || hweEmitted[0].Version != "6.8.0-49.49~22.04.1" {
			t.Fatalf("expected ONLY running linux-hwe-6.8@6.8.0-49.49~22.04.1, got %+v", hweEmitted)
		}
	})

	t.Run("rpm_and_apk_running_kernel_matching", func(t *testing.T) {
		origFn := runningKernelReleaseFn
		t.Cleanup(func() { runningKernelReleaseFn = origFn })

		// RPM (Rocky Linux 9): 2 installed kernels, only running 5.14.0-427.37.1.el9_4 should emit.
		runningKernelReleaseFn = func() string { return "5.14.0-427.37.1.el9_4.x86_64" }
		rpmRaw := strings.Join([]string{
			"(none)\tkernel-core\t5.14.0-362.24.1.el9_3\tkernel-5.14.0-362.24.1.el9_3.src.rpm",
			"(none)\tkernel\t5.14.0-362.24.1.el9_3\tkernel-5.14.0-362.24.1.el9_3.src.rpm",
			"(none)\tkernel-core\t5.14.0-427.37.1.el9_4\tkernel-5.14.0-427.37.1.el9_4.src.rpm",
			"(none)\tkernel\t5.14.0-427.37.1.el9_4\tkernel-5.14.0-427.37.1.el9_4.src.rpm",
			"1\topenssl-libs\t3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm",
		}, "\n") + "\n"
		var rpmEmitted []PackageRef
		parseRPMQueryOutput([]byte(rpmRaw), "Rocky Linux:9", nil, func(p PackageRef) {
			rpmEmitted = append(rpmEmitted, p)
		})
		if len(rpmEmitted) != 3 {
			t.Fatalf("expected 3 RPM packages (old 362 kernel skipped), got %+v", rpmEmitted)
		}
		for _, p := range rpmEmitted {
			if strings.Contains(p.Version, "362.24.1") {
				t.Fatalf("stale unbooted RPM kernel emitted: %+v", p)
			}
		}

		// Alpine (/lib/apk/db/installed): running 6.6.58-0-lts keeps ONLY linux-lts@6.6.58-r0 + non-kernel openssl.
		runningKernelReleaseFn = func() string { return "6.6.58-0-lts" }
		apkDB := strings.Join([]string{
			"P:linux-lts",
			"V:6.6.50-r0",
			"o:linux-lts",
			"",
			"P:linux-lts",
			"V:6.6.58-r0",
			"o:linux-lts",
			"",
			"P:linux-virt",
			"V:6.6.58-r0",
			"o:linux-virt",
			"",
			"P:openssl",
			"V:3.3.2-r0",
			"o:openssl",
			"",
		}, "\n")
		var apkEmitted []PackageRef
		apkParseInstalledDB([]byte(apkDB), "Alpine:v3.20", nil, nil, func(p PackageRef) {
			apkEmitted = append(apkEmitted, p)
		})
		if len(apkEmitted) != 2 {
			t.Fatalf("expected 2 APK packages (linux-lts@6.6.58-r0 and openssl), got %+v", apkEmitted)
		}
		apkByName := make(map[string]string)
		for _, p := range apkEmitted {
			apkByName[p.Name] = p.Version
		}
		if apkByName["linux-lts"] != "6.6.58-r0" || apkByName["openssl"] != "3.3.2-r0" {
			t.Fatalf("unexpected APK inventory: %+v", apkByName)
		}
		if _, bad := apkByName["linux-virt"]; bad {
			t.Fatalf("non-running Alpine kernel flavor linux-virt should be excluded: %+v", apkByName)
		}
	})
}

func TestV050AuditPersistenceV2ToV3SymlinkMigration(t *testing.T) {
	systemdDir := filepath.Join(t.TempDir(), "etc", "systemd", "system")
	libSystemdDir := filepath.Join(t.TempDir(), "lib", "systemd", "system")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(libSystemdDir, 0o755); err != nil {
		t.Fatal(err)
	}

	sshUnitContent := []byte("[Unit]\nDescription=OpenBSD Secure Shell server\n")
	sshRealUnit := filepath.Join(libSystemdDir, "ssh.service")
	if err := os.WriteFile(sshRealUnit, sshUnitContent, 0o644); err != nil {
		t.Fatal(err)
	}
	evilUnit := filepath.Join(libSystemdDir, "evil.service")
	if err := os.WriteFile(evilUnit, []byte("[Service]\nExecStart=/tmp/evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Existing systemd alias and mask symlinks (the exact v0.4.2 upgrade false-alert trigger!).
	sshdAlias := filepath.Join(systemdDir, "sshd.service")
	maskedUnit := filepath.Join(systemdDir, "masked.service")
	regularUnit := filepath.Join(systemdDir, "app.service")
	if err := os.Symlink(sshRealUnit, sshdAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", maskedUnit); err != nil {
		t.Fatal(err)
	}
	appContent := []byte("[Service]\nExecStart=/usr/bin/app\n")
	if err := os.WriteFile(regularUnit, appContent, 0o644); err != nil {
		t.Fatal(err)
	}

	// Legacy v2 baseline stored raw sha256 content hashes (NOT "symlink:<hash>") for symlinks!
	hash16 := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])[:16]
	}
	v2Baseline := map[string]string{
		persistenceBaselineSchemaKey: "v2",
		sshdAlias:                    hash16(sshUnitContent),
		maskedUnit:                   hash16(nil),
		regularUnit:                  hash16(appContent),
	}
	rawV2, _ := json.Marshal(v2Baseline)
	bs := &narrowMemBaselineStore{}
	_ = bs.SetBaseline(context.Background(), "persistence_hashes:hub-de-1", string(rawV2))

	ic := NewIntrusionCollector("hub-de-1", time.Minute, nil, nil, nil)
	ic.procRoot = t.TempDir()
	ic.passwdPath = filepath.Join(t.TempDir(), "no-passwd")
	ic.persistenceGlobs = []string{filepath.Join(systemdDir, "*.service")}
	ic.SetBaselineStore(bs)

	// Pass 1 (v2 -> v3 upgrade): ZERO false persistence_symlink alerts!
	if fs := ic.AuditPersistence(); len(fs) != 0 {
		t.Fatalf("expected 0 findings on v2 -> v3 migration of existing systemd symlinks, got %+v", fs)
	}

	// Verify baseline migrated cleanly to v3 with "symlink:<hash>" format persisted.
	b, err := bs.GetBaseline(context.Background(), "persistence_hashes:hub-de-1")
	if err != nil || b == nil {
		t.Fatalf("missing persisted v3 baseline: %v", err)
	}
	var saved map[string]string
	if err := json.Unmarshal([]byte(b.ValueJSON), &saved); err != nil {
		t.Fatal(err)
	}
	if saved[persistenceBaselineSchemaKey] != "v3" {
		t.Fatalf("schema = %q, want v3", saved[persistenceBaselineSchemaKey])
	}
	if !strings.HasPrefix(saved[sshdAlias], "symlink:") || !strings.HasPrefix(saved[maskedUnit], "symlink:") {
		t.Fatalf("expected symlink entries migrated to symlink:<hash>, got sshd=%q masked=%q", saved[sshdAlias], saved[maskedUnit])
	}

	// Pass 2 (steady state on v3): ZERO findings.
	if fs := ic.AuditPersistence(); len(fs) != 0 {
		t.Fatalf("expected 0 findings in v3 steady state, got %+v", fs)
	}

	// Pass 3 (post-upgrade attack on v3): replacing a regular file with a symlink MUST fire SeverityHigh!
	if err := os.Remove(regularUnit); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evilUnit, regularUnit); err != nil {
		t.Fatal(err)
	}
	fsSwap := ic.AuditPersistence()
	if len(fsSwap) != 1 || fsSwap[0].Rule != "persistence_symlink" || fsSwap[0].File != regularUnit || fsSwap[0].Severity != core.SeverityHigh {
		t.Fatalf("expected SeverityHigh persistence_symlink on post-upgrade regular->symlink swap, got %+v", fsSwap)
	}

	// Pass 4 (retarget migrated symlink on v3): MUST ALSO fire SeverityHigh!
	if err := os.Remove(sshdAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evilUnit, sshdAlias); err != nil {
		t.Fatal(err)
	}
	fsRetarget := ic.AuditPersistence()
	if len(fsRetarget) != 1 || fsRetarget[0].Rule != "persistence_symlink" || fsRetarget[0].File != sshdAlias || fsRetarget[0].Severity != core.SeverityHigh {
		t.Fatalf("expected SeverityHigh persistence_symlink on symlink retarget, got %+v", fsRetarget)
	}

	// Adversarial check: during a schema upgrade, if a baseline entry ALREADY had "symlink:<old>"
	// and its target changed, it MUST NOT be silently suppressed.
	retargetV2 := map[string]string{
		persistenceBaselineSchemaKey: "v2",
		sshdAlias:                    "symlink:0000111122223333",
	}
	rawRetargetV2, _ := json.Marshal(retargetV2)
	bs2 := &narrowMemBaselineStore{}
	_ = bs2.SetBaseline(context.Background(), "persistence_hashes:hub-de-2", string(rawRetargetV2))
	ic2 := NewIntrusionCollector("hub-de-2", time.Minute, nil, nil, nil)
	ic2.procRoot = t.TempDir()
	ic2.passwdPath = filepath.Join(t.TempDir(), "no-passwd")
	ic2.persistenceGlobs = []string{sshdAlias}
	ic2.SetBaselineStore(bs2)
	fsExistingSymChanged := ic2.AuditPersistence()
	if len(fsExistingSymChanged) != 1 || fsExistingSymChanged[0].Rule != "persistence_symlink" {
		t.Fatalf("expected changed symlink:<old> entry to still alert during schema upgrade, got %+v", fsExistingSymChanged)
	}
}

func TestV050L7HTTPFloodDetection(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)

	mkNginxLine := func(ip, uri string, status int, bytes string) string {
		return fmt.Sprintf(`%s - - [25/Dec/2026:16:00:00 +0000] "GET %s HTTP/1.1" %d %s`, ip, uri, status, bytes)
	}

	t.Run("single_ip_http_flood_and_sliding_window", func(t *testing.T) {
		dc := NewDDOSLogsCollector("hub-de-1", 15*time.Second, nil, nil, nil)

		var lines []string
		for i := 0; i < 100; i++ {
			lines = append(lines, mkNginxLine("198.51.100.42", fmt.Sprintf("/api/v1/search?q=%d", i), 200, "512"))
		}
		for i := 0; i < 20; i++ {
			lines = append(lines, mkNginxLine("198.51.100.42", "/api/v1/search", 502, "-"))
		}
		for i := 0; i < 10; i++ {
			lines = append(lines, mkNginxLine("198.51.100.42", "/healthz", 499, "0"))
		}

		sigs := dc.AnalyzeAccessLogLines(lines, t0)
		var floodSig *core.Signal
		for i := range sigs {
			if sigs[i].Fingerprint == "http_flood:hub-de-1:198.51.100.42" {
				floodSig = &sigs[i]
				break
			}
		}
		if floodSig == nil {
			t.Fatalf("expected http_flood:hub-de-1:198.51.100.42 signal, got %+v", sigs)
		}
		if floodSig.Severity != core.SeverityHigh || !floodSig.ForceImmediate {
			t.Fatalf("expected SeverityHigh + ForceImmediate=true, got sev=%s force=%v", floodSig.Severity, floodSig.ForceImmediate)
		}
		wantTitle := "L7 HTTP flood from 198.51.100.42 (130 req/10s)"
		if floodSig.Title != wantTitle {
			t.Fatalf("title = %q, want %q", floodSig.Title, wantTitle)
		}
		if floodSig.RawData["ip"] != "198.51.100.42" ||
			floodSig.RawData["hits"] != 130 ||
			floodSig.RawData["rps"] != 13.0 ||
			floodSig.RawData["window_sec"] != 10 ||
			floodSig.RawData["status_5xx"] != 20 ||
			floodSig.RawData["status_499"] != 10 ||
			floodSig.RawData["top_path"] != "/api/v1/search" {
			t.Fatalf("unexpected RawData: %+v", floodSig.RawData)
		}

		// Multi-batch 10s window expiry check + IPv6 /64 normalization.
		dcWin := NewDDOSLogsCollector("hub-de-1", 15*time.Second, nil, nil, nil)
		var b1, b2 []string
		for i := 0; i < 70; i++ {
			b1 = append(b1, mkNginxLine(fmt.Sprintf("2001:db8:cafe:9::%x", i+1), "/api/login", 200, "128"))
		}
		for i := 0; i < 60; i++ {
			b2 = append(b2, mkNginxLine(fmt.Sprintf("2001:db8:cafe:9::%x", i+100), "/api/login", 503, "-"))
		}
		if s := dcWin.AnalyzeAccessLogLines(b1, t0); len(s) != 0 {
			t.Fatalf("expected 0 signals for 70 req/10s (<120), got %+v", s)
		}
		s2 := dcWin.AnalyzeAccessLogLines(b2, t0.Add(4*time.Second))
		if len(s2) != 1 || s2[0].Fingerprint != "http_flood:hub-de-1:2001:db8:cafe:9::/64" || s2[0].RawData["hits"] != 130 {
			t.Fatalf("expected IPv6 /64 per-IP http_flood (130 req/10s across 2 batches), got %+v", s2)
		}
		// After 15s (>10s window), previous 130 expired; 60 new requests must NOT fire.
		if s3 := dcWin.AnalyzeAccessLogLines(b2, t0.Add(15*time.Second)); len(s3) != 0 {
			t.Fatalf("expected 0 signals after 10s window expired (only 60 reqs), got %+v", s3)
		}
	})

	t.Run("distributed_l7_http_flood_error_ratio_and_volume_thresholds", func(t *testing.T) {
		dc := NewDDOSLogsCollector("hub-de-1", 15*time.Second, nil, nil, nil)

		// 600 req/10s across 10 IPs (60 req/IP < 120 per-IP threshold) with 50% HTTP 503 -> global Critical!
		var lines []string
		for ipIdx := 1; ipIdx <= 10; ipIdx++ {
			ip := fmt.Sprintf("198.51.100.%d", ipIdx)
			for i := 0; i < 30; i++ {
				lines = append(lines, mkNginxLine(ip, "/api/checkout", 503, "-"))
				lines = append(lines, mkNginxLine(ip, "/api/checkout", 200, "256"))
			}
		}

		sigs := dc.AnalyzeAccessLogLines(lines, t0)
		if len(sigs) != 1 {
			t.Fatalf("expected exactly 1 global http_flood signal (per-IP 60 < 120), got %+v", sigs)
		}
		gs := sigs[0]
		if gs.Fingerprint != "http_flood:hub-de-1:global" || gs.Severity != core.SeverityCritical || !gs.ForceImmediate {
			t.Fatalf("unexpected global flood signal: %+v", gs)
		}
		wantTitle := "Distributed L7 HTTP flood on hub-de-1 (600 req/10s, 10 IPs)"
		if gs.Title != wantTitle {
			t.Fatalf("title = %q, want %q", gs.Title, wantTitle)
		}
		if gs.RawData["total_hits"] != 600 ||
			gs.RawData["unique_ips"] != 10 ||
			gs.RawData["error_pct"] != 50.0 ||
			gs.RawData["window_sec"] != 10 {
			t.Fatalf("unexpected global RawData: %+v", gs.RawData)
		}
		topIPs, ok := gs.RawData["top_ips"].([]map[string]any)
		if !ok || len(topIPs) != 5 {
			t.Fatalf("expected top_ips with 5 entries, got %#v", gs.RawData["top_ips"])
		}

		// Benign 600 req/10s across 10 IPs with 0% errors (<1000 req/10s) -> ZERO flood alerts!
		dcBenign := NewDDOSLogsCollector("hub-de-1", 15*time.Second, nil, nil, nil)
		var benignLines []string
		for ipIdx := 1; ipIdx <= 10; ipIdx++ {
			ip := fmt.Sprintf("198.51.100.%d", ipIdx)
			for i := 0; i < 60; i++ {
				benignLines = append(benignLines, mkNginxLine(ip, "/static/app.js", 200, "1024"))
			}
		}
		if got := dcBenign.AnalyzeAccessLogLines(benignLines, t0); len(got) != 0 {
			t.Fatalf("expected 0 signals for 600 benign 200 OK req/10s (<1000, 0%% errors), got %+v", got)
		}

		// High-volume 1000 req/10s across 10 IPs even with 0% errors -> global Critical!
		var volLines []string
		for ipIdx := 1; ipIdx <= 10; ipIdx++ {
			ip := fmt.Sprintf("198.51.100.%d", ipIdx)
			for i := 0; i < 40; i++ {
				volLines = append(volLines, mkNginxLine(ip, "/static/app.js", 200, "1024"))
			}
		}
		volSigs := dcBenign.AnalyzeAccessLogLines(volLines, t0.Add(2*time.Second))
		if len(volSigs) != 1 || volSigs[0].Fingerprint != "http_flood:hub-de-1:global" || volSigs[0].Severity != core.SeverityCritical {
			t.Fatalf("expected global Critical http_flood at 1000 req/10s across 10 IPs, got %+v", volSigs)
		}
	})

	t.Run("cdn_owner_loopback_exempt_and_real_client_ip_attribution", func(t *testing.T) {
		cfg := config.DefaultConfig()
		guard := policy.NewGuard(cfg)
		guard.WhitelistOwnerIP("203.0.113.10", time.Hour, "test owner")
		dc := NewDDOSLogsCollector("hub-de-1", 15*time.Second, guard, nil, nil)

		var exemptLines []string
		for i := 0; i < 200; i++ {
			// Bare Cloudflare CDN edge IP without real-IP header
			exemptLines = append(exemptLines, mkNginxLine("104.23.229.56", "/api/feed", 200, "512"))
			// Owner IP
			exemptLines = append(exemptLines, mkNginxLine("203.0.113.10", "/api/admin", 200, "512"))
			// Loopback IPv4 & IPv6 healthchecks
			exemptLines = append(exemptLines, mkNginxLine("127.0.0.1", "/metrics", 200, "512"))
			exemptLines = append(exemptLines, mkNginxLine("::1", "/healthz", 200, "64"))
			// Cloudflare forwarding owner IP via CF-Connecting-IP
			exemptLines = append(exemptLines, `{"request":{"client_ip":"104.23.229.56","uri":"/api/admin","headers":{"Cf-Connecting-Ip":["203.0.113.10"]}},"status":200,"size":256}`)
		}
		if sigs := dc.AnalyzeAccessLogLines(exemptLines, t0); len(sigs) != 0 {
			t.Fatalf("expected 0 flood signals for CDN/owner/loopback IPs, got %+v", sigs)
		}

		// Cloudflare forwarding real attacker IP via CF-Connecting-IP -> MUST blame attacker, NEVER Cloudflare!
		var cfAttackLines []string
		for i := 0; i < 130; i++ {
			cfAttackLines = append(cfAttackLines, `{"request":{"client_ip":"104.23.229.56","uri":"/api/v2/items","headers":{"Cf-Connecting-Ip":["198.51.100.77"]}},"status":503,"size":128}`)
		}
		cfSigs := dc.AnalyzeAccessLogLines(cfAttackLines, t0)
		if len(cfSigs) != 1 || cfSigs[0].Fingerprint != "http_flood:hub-de-1:198.51.100.77" {
			t.Fatalf("expected real client IP 198.51.100.77 attributed via CF-Connecting-IP, got %+v", cfSigs)
		}
	})

	t.Run("bounded_map_expired_first_eviction_and_botnet_50k_ips", func(t *testing.T) {
		// 1. Expired-first eviction preserves live entries.
		dc := NewDDOSLogsCollector("hub-de-1", 15*time.Second, nil, nil, nil)
		expiredAt := t0.Add(-30 * time.Second)
		for i := 0; i < maxTrackedWindowIPs-1; i++ {
			k := fmt.Sprintf("198.51.%d.%d", (i/250)+1, (i%250)+1)
			dc.httpReqWindow[k] = []httpReqBucket{{ts: expiredAt, hits: 1}}
		}
		liveKey := "203.0.113.200"
		dc.httpReqWindow[liveKey] = []httpReqBucket{{ts: t0.Add(-2 * time.Second), hits: 50}}

		dc.AnalyzeAccessLogLines([]string{mkNginxLine("203.0.113.201", "/", 200, "64")}, t0)
		if _, ok := dc.httpReqWindow[liveKey]; !ok {
			t.Fatalf("expected live IP %s preserved during expired-first eviction", liveKey)
		}
		if len(dc.httpReqWindow) != 2 {
			t.Fatalf("expected 4095 expired entries pruned leaving 2 active IPs, got %d", len(dc.httpReqWindow))
		}

		// 2. 50k-IP botnet flood MUST NOT OOM or exceed maxTrackedWindowIPs, while STILL firing global + heavy-hitter!
		dcBot := NewDDOSLogsCollector("hub-de-1", 15*time.Second, nil, nil, nil)
		botLines := make([]string, 0, 50150)
		for i := 0; i < 50000; i++ {
			ip := fmt.Sprintf("198.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
			if i&0xff == 0 {
				ip = fmt.Sprintf("198.%d.%d.1", 10+((i>>16)&0x3f), (i>>8)&0xff)
			}
			botLines = append(botLines, mkNginxLine(ip, "/api/home", 503, "-"))
		}
		for i := 0; i < 150; i++ {
			botLines = append(botLines, mkNginxLine("203.0.113.99", "/api/heavy", 503, "-"))
		}
		botSigs := dcBot.AnalyzeAccessLogLines(botLines, t0)
		if len(dcBot.httpReqWindow) > maxTrackedWindowIPs {
			t.Fatalf("httpReqWindow exceeded cap %d: got %d", maxTrackedWindowIPs, len(dcBot.httpReqWindow))
		}
		foundGlobal := false
		foundHeavy := false
		for _, s := range botSigs {
			if s.Fingerprint == "http_flood:hub-de-1:global" && s.Severity == core.SeverityCritical {
				foundGlobal = true
				if s.RawData["total_hits"] != 50150 {
					t.Errorf("expected total_hits=50150, got %v", s.RawData["total_hits"])
				}
			}
			if s.Fingerprint == "http_flood:hub-de-1:203.0.113.99" && s.Severity == core.SeverityHigh {
				foundHeavy = true
			}
		}
		if !foundGlobal || !foundHeavy {
			t.Fatalf("expected both global Critical and heavy-hitter High signals under 50k-IP botnet, got %+v", botSigs)
		}
	})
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
