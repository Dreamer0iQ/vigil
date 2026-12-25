package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestParseCVSS3Vector(t *testing.T) {
	cases := []struct {
		name string
		vec  string
		want float64
	}{
		{
			name: "critical network RCE unchanged scope",
			vec:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			want: 9.8,
		},
		{
			name: "medium changed scope low priv",
			vec:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
			want: 6.4,
		},
		{
			name: "low local high complexity high priv",
			vec:  "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
			want: 1.8,
		},
		{
			name: "max score capped at 10.0",
			vec:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			want: 10.0,
		},
		{
			name: "ubuntu advisory DoS medium 5.9",
			vec:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
			want: 5.9,
		},
		{
			name: "cvss 3.0 xss 6.1",
			vec:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			want: 6.1,
		},
		{
			name: "with temporal metrics appended",
			vec:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C",
			want: 9.8,
		},
		{
			name: "zero impact returns 0.0",
			vec:  "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
			want: 0.0,
		},
		{
			name: "unsupported cvss v2 vector",
			vec:  "AV:N/AC:L/Au:N/C:P/I:P/A:P",
			want: 0.0,
		},
		{
			name: "missing metric returns 0.0",
			vec:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
			want: 0.0,
		},
		{
			name: "invalid metric value returns 0.0",
			vec:  "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			want: 0.0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCVSS3Vector(tc.vec)
			if math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("parseCVSS3Vector(%q) = %.1f, want %.1f", tc.vec, got, tc.want)
			}
		})
	}
}

func TestParseOSVCVSSAndUbuntuPriority(t *testing.T) {
	t.Run("cvss3 vector preferred over ubuntu qualitative severity", func(t *testing.T) {
		var v osvVuln
		if err := json.Unmarshal([]byte(`{
			"id": "UBUNTU-CVE-2025-6491",
			"severity": [
				{"type": "Ubuntu", "score": "low"},
				{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
			],
			"database_specific": {"ubuntu_priority": "medium"}
		}`), &v); err != nil {
			t.Fatal(err)
		}
		if got := parseOSVCVSS(v, false); got != 9.8 {
			t.Fatalf("parseOSVCVSS = %.1f, want 9.8", got)
		}
	})

	t.Run("numeric cvss still supported", func(t *testing.T) {
		var v osvVuln
		if err := json.Unmarshal([]byte(`{
			"id": "CVE-2026-0001",
			"severity": [{"type": "CVSS_V3", "score": "8.1"}]
		}`), &v); err != nil {
			t.Fatal(err)
		}
		if got := parseOSVCVSS(v, false); got != 8.1 {
			t.Fatalf("parseOSVCVSS = %.1f, want 8.1", got)
		}
	})

	priorities := []struct {
		label string
		want  float64
	}{
		{"critical", 9.0},
		{"high", 7.5},
		{"medium", 5.5},
		{"moderate", 5.5},
		{"low", 3.0},
		{"negligible", 1.0},
	}
	for _, tc := range priorities {
		t.Run("database_specific ubuntu_priority "+tc.label, func(t *testing.T) {
			var v osvVuln
			v.DatabaseSpecific.UbuntuPriority = tc.label
			if got := parseOSVCVSS(v, false); got != tc.want {
				t.Fatalf("parseOSVCVSS(db ubuntu_priority=%q) = %.1f, want %.1f", tc.label, got, tc.want)
			}
		})
		t.Run("ecosystem_specific ubuntu_priority "+tc.label, func(t *testing.T) {
			var v osvVuln
			v.EcosystemSpecific.UbuntuPriority = tc.label
			if got := parseOSVCVSS(v, false); got != tc.want {
				t.Fatalf("parseOSVCVSS(eco ubuntu_priority=%q) = %.1f, want %.1f", tc.label, got, tc.want)
			}
		})
		t.Run("affected ecosystem_specific ubuntu_priority "+tc.label, func(t *testing.T) {
			var v osvVuln
			var aff osvAffected
			aff.EcosystemSpecific.UbuntuPriority = tc.label
			v.Affected = []osvAffected{aff}
			if got := parseOSVCVSS(v, false); got != tc.want {
				t.Fatalf("parseOSVCVSS(affected ubuntu_priority=%q) = %.1f, want %.1f", tc.label, got, tc.want)
			}
		})
		t.Run("severity Ubuntu type "+tc.label, func(t *testing.T) {
			var v osvVuln
			if err := json.Unmarshal([]byte(`{"severity":[{"type":"Ubuntu","score":"`+tc.label+`"}]}`), &v); err != nil {
				t.Fatal(err)
			}
			if got := parseOSVCVSS(v, false); got != tc.want {
				t.Fatalf("parseOSVCVSS(severity Ubuntu=%q) = %.1f, want %.1f", tc.label, got, tc.want)
			}
		})
	}

	t.Run("affected ecosystem_specific severity fallback", func(t *testing.T) {
		var v osvVuln
		var aff osvAffected
		aff.EcosystemSpecific.Severity = "HIGH"
		v.Affected = []osvAffected{aff}
		if got := parseOSVCVSS(v, false); got != 7.5 {
			t.Fatalf("parseOSVCVSS(affected severity=HIGH) = %.1f, want 7.5", got)
		}
	})

	t.Run("KEV floor when score is zero", func(t *testing.T) {
		var v osvVuln
		if got := parseOSVCVSS(v, true); got != 9.0 {
			t.Fatalf("parseOSVCVSS(empty, isKEV=true) = %.1f, want 9.0", got)
		}
		if got := parseOSVCVSS(v, false); got != 0.0 {
			t.Fatalf("parseOSVCVSS(empty, isKEV=false) = %.1f, want 0.0", got)
		}
	})
}

func TestDetectDPKGRelease(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name        string
		content     string
		wantEco     string
		wantVerID   string
		wantBaseEco string
	}{
		{
			name:        "ubuntu 20.04 LTS",
			content:     "PRETTY_NAME=\"Ubuntu 20.04.6 LTS\"\nID=ubuntu\nVERSION_ID=\"20.04\"\n",
			wantEco:     "Ubuntu:20.04:LTS",
			wantVerID:   "20.04",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "ubuntu 20.04 minimal without pretty name",
			content:     "ID=ubuntu\nVERSION_ID=\"20.04\"\n",
			wantEco:     "Ubuntu:20.04:LTS",
			wantVerID:   "20.04",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "ubuntu 22.04 LTS",
			content:     "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n",
			wantEco:     "Ubuntu:22.04:LTS",
			wantVerID:   "22.04",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "ubuntu 24.04 LTS",
			content:     "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
			wantEco:     "Ubuntu:24.04:LTS",
			wantVerID:   "24.04",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "ubuntu 23.10 non-LTS",
			content:     "PRETTY_NAME=\"Ubuntu 23.10\"\nID=ubuntu\nVERSION_ID=\"23.10\"\n",
			wantEco:     "Ubuntu:23.10",
			wantVerID:   "23.10",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "ubuntu 25.04 non-LTS odd year",
			content:     "PRETTY_NAME=\"Ubuntu 25.04\"\nID=ubuntu\nVERSION_ID=\"25.04\"\n",
			wantEco:     "Ubuntu:25.04",
			wantVerID:   "25.04",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "ubuntu missing VERSION_ID falls back",
			content:     "ID=ubuntu\n",
			wantEco:     "Ubuntu",
			wantVerID:   "",
			wantBaseEco: "Ubuntu",
		},
		{
			name:        "debian 12",
			content:     "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
			wantEco:     "Debian:12",
			wantVerID:   "12",
			wantBaseEco: "Debian",
		},
		{
			name:        "debian 11",
			content:     "ID='debian'\nVERSION_ID='11'\n",
			wantEco:     "Debian:11",
			wantVerID:   "11",
			wantBaseEco: "Debian",
		},
		{
			name:        "debian missing VERSION_ID falls back",
			content:     "ID=debian\n",
			wantEco:     "Debian",
			wantVerID:   "",
			wantBaseEco: "Debian",
		},
		{
			name:        "unknown distro",
			content:     "ID=alpine\nVERSION_ID=\"3.20\"\n",
			wantEco:     "",
			wantVerID:   "",
			wantBaseEco: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name)
			if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			gotEco, gotVer := detectDPKGRelease(p)
			if gotEco != tc.wantEco || gotVer != tc.wantVerID {
				t.Fatalf("detectDPKGRelease(%s) = (%q, %q), want (%q, %q)", tc.name, gotEco, gotVer, tc.wantEco, tc.wantVerID)
			}
			if gotVersioned := detectDPKGEcosystemVersioned(p); gotVersioned != tc.wantEco {
				t.Fatalf("detectDPKGEcosystemVersioned(%s) = %q, want %q", tc.name, gotVersioned, tc.wantEco)
			}
			if gotBase := detectDPKGEcosystem(p); gotBase != tc.wantBaseEco {
				t.Fatalf("detectDPKGEcosystem(%s) = %q, want %q", tc.name, gotBase, tc.wantBaseEco)
			}
		})
	}

	if eco, ver := detectDPKGRelease(filepath.Join(dir, "missing")); eco != "" || ver != "" {
		t.Fatalf("detectDPKGRelease(missing) = (%q, %q), want empty", eco, ver)
	}
}

func TestQueryOSVBatchReleaseScopedPatchVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					// pkg 0: openssl on Ubuntu:20.04:LTS -> has matching 20.04:LTS fix amidst 16.04 ESM & 24.04
					map[string]any{"vulns": []any{map[string]string{"id": "UBUNTU-CVE-2025-1001", "modified": "2025-12-01T00:00:00Z"}}},
					// pkg 1: tzdata on Ubuntu:20.04:LTS -> ONLY has 16.04 ESM, 20.04 Pro ESM, and 24.04 fixes -> must NOT pick them!
					map[string]any{"vulns": []any{map[string]string{"id": "UBUNTU-CVE-2025-1002", "modified": "2025-12-01T00:00:00Z"}}},
					// pkg 2: php8.1-fpm on Ubuntu:22.04:LTS -> binary package listed under php8.1 source entry
					map[string]any{"vulns": []any{map[string]string{"id": "UBUNTU-CVE-2025-6491", "modified": "2025-12-01T00:00:00Z"}}},
					// pkg 3: curl on Ubuntu:20.04:LTS -> advisory uses "Ubuntu:20.04" without :LTS suffix
					map[string]any{"vulns": []any{map[string]string{"id": "UBUNTU-CVE-2025-1003", "modified": "2025-12-01T00:00:00Z"}}},
				},
			})
		case "/v1/vulns/UBUNTU-CVE-2025-1001":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "UBUNTU-CVE-2025-1001",
				"upstream": []string{"CVE-2025-1001"},
				"summary":  "OpenSSL multi-release advisory",
				"severity": []any{
					map[string]string{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				},
				"affected": []any{
					map[string]any{
						"package": map[string]string{"name": "openssl", "ecosystem": "Ubuntu:Pro:16.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "2.26.1-1ubuntu1~16.04.8+esm4"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "3.0.13-0ubuntu3.4"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "openssl", "ecosystem": "Ubuntu:20.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "1.1.1f-1ubuntu2.23"}}}},
					},
				},
			})
		case "/v1/vulns/UBUNTU-CVE-2025-1002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "UBUNTU-CVE-2025-1002",
				"summary":           "Only fixed in other releases or Pro ESM",
				"database_specific": map[string]string{"ubuntu_priority": "medium"},
				"affected": []any{
					map[string]any{
						"package": map[string]string{"name": "tzdata", "ecosystem": "Ubuntu:Pro:16.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "2.26.1-1ubuntu1~16.04.8+esm4"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "tzdata", "ecosystem": "Ubuntu:Pro:20.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "2024a-0ubuntu0.20.04.1+esm1"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "tzdata", "ecosystem": "Ubuntu:24.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "3.20251202.1ubuntu0.24.04.1"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "tzdata", "ecosystem": "Ubuntu:20.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"introduced": "0"}}}},
					},
				},
			})
		case "/v1/vulns/UBUNTU-CVE-2025-6491":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "UBUNTU-CVE-2025-6491",
				"upstream": []string{"CVE-2025-6491"},
				"severity": []any{
					map[string]string{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"},
					map[string]string{"type": "Ubuntu", "score": "medium"},
				},
				"affected": []any{
					map[string]any{
						"package": map[string]string{"name": "php8.3", "ecosystem": "Ubuntu:24.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "8.3.6-0ubuntu0.24.04.5"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "php8.1", "ecosystem": "Ubuntu:22.04:LTS"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "8.1.2-1ubuntu2.22"}}}},
						"ecosystem_specific": map[string]any{
							"binaries": []any{
								map[string]string{"binary_name": "php8.1-fpm", "binary_version": "8.1.2-1ubuntu2.22"},
							},
						},
					},
				},
			})
		case "/v1/vulns/UBUNTU-CVE-2025-1003":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "UBUNTU-CVE-2025-1003",
				"severity": []any{map[string]string{"type": "Ubuntu", "score": "high"}},
				"affected": []any{
					map[string]any{
						"package": map[string]string{"name": "curl", "ecosystem": "Ubuntu:22.04"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "7.81.0-1ubuntu1.16"}}}},
					},
					map[string]any{
						"package": map[string]string{"name": "curl", "ecosystem": "Ubuntu:20.04"},
						"ranges":  []any{map[string]any{"events": []any{map[string]string{"fixed": "7.68.0-1ubuntu2.22"}}}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	vc := NewVulnsCollector("de-node", time.Hour, filepath.Join(t.TempDir(), "cache.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vc)

	pkgs := []PackageRef{
		{Name: "openssl", Version: "1.1.1f-1ubuntu2.20", Ecosystem: "Ubuntu:20.04:LTS", Exposed: true},
		{Name: "tzdata", Version: "2023c-0ubuntu0.20.04.1", Ecosystem: "Ubuntu:20.04:LTS"},
		{Name: "php8.1-fpm", Version: "8.1.2-1ubuntu2.20", Ecosystem: "Ubuntu:22.04:LTS", Exposed: true},
		{Name: "curl", Version: "7.68.0-1ubuntu2.20", Ecosystem: "Ubuntu:20.04:LTS"},
	}
	kevSet := map[string]struct{}{"CVE-2025-1001": {}}

	findings, err := vc.QueryOSVBatch(ctx, pkgs, kevSet)
	if err != nil {
		t.Fatalf("QueryOSVBatch failed: %v", err)
	}
	if len(findings) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(findings), findings)
	}

	// 0: openssl on Ubuntu 20.04 -> exact 20.04 patch, CVSS 9.8, KEV via upstream
	if !findings[0].PatchAvailable || findings[0].PatchVersion != "1.1.1f-1ubuntu2.23" {
		t.Fatalf("openssl patch mismatch: avail=%v ver=%q", findings[0].PatchAvailable, findings[0].PatchVersion)
	}
	if findings[0].CVSS != 9.8 || !findings[0].KEV {
		t.Fatalf("openssl CVSS/KEV mismatch: cvss=%.1f kev=%v", findings[0].CVSS, findings[0].KEV)
	}

	// 1: tzdata on Ubuntu 20.04 -> MUST NOT grab 16.04 ESM, 20.04 Pro ESM, or 24.04 patch!
	if findings[1].PatchAvailable || findings[1].PatchVersion != "" {
		t.Fatalf("tzdata leaked cross-release/ESM patch: avail=%v ver=%q", findings[1].PatchAvailable, findings[1].PatchVersion)
	}
	if findings[1].CVSS != 5.5 {
		t.Fatalf("tzdata CVSS mismatch: got %.1f, want 5.5 (medium ubuntu_priority)", findings[1].CVSS)
	}

	// 2: php8.1-fpm on Ubuntu 22.04 -> matched via ecosystem_specific.binaries on 22.04, CVSS 5.9
	if !findings[2].PatchAvailable || findings[2].PatchVersion != "8.1.2-1ubuntu2.22" {
		t.Fatalf("php8.1-fpm patch mismatch: avail=%v ver=%q", findings[2].PatchAvailable, findings[2].PatchVersion)
	}
	if findings[2].CVSS != 5.9 {
		t.Fatalf("php8.1-fpm CVSS mismatch: got %.1f, want 5.9", findings[2].CVSS)
	}

	// 3: curl on Ubuntu 20.04:LTS matching "Ubuntu:20.04" without :LTS, Ubuntu high -> 7.5
	if !findings[3].PatchAvailable || findings[3].PatchVersion != "7.68.0-1ubuntu2.22" {
		t.Fatalf("curl patch mismatch: avail=%v ver=%q", findings[3].PatchAvailable, findings[3].PatchVersion)
	}
	if findings[3].CVSS != 7.5 {
		t.Fatalf("curl CVSS mismatch: got %.1f, want 7.5", findings[3].CVSS)
	}
}

func TestParseDPKGQuerySourcePackagesInstalledOnlyAndShortNameCorrelation(t *testing.T) {
	ports := []core.PortExposure{
		{ProcessName: "sshd", Public: true},
		{ProcessName: "redis-server", Public: true},
		{ProcessName: "tomcat", Public: true},
		{ProcessName: "haproxy", Public: true},
		{ProcessName: "caddy", Public: true},
	}

	raw := strings.Join([]string{
		"rc\topenssl-old\t1.1.1-1\topenssl-old\t1.1.1-1",
		"ii\topenssh-client\t1:8.9p1-3ubuntu0.10\topenssh\t1:8.9p1-3ubuntu0.10",
		"ii\topenssh-server\t1:8.9p1-3ubuntu0.10\topenssh\t1:8.9p1-3ubuntu0.10",
		"ii\tlibssl3\t3.0.2-0ubuntu1.18\topenssl\t3.0.2-0ubuntu1.18",
		"ii\ted\t1.18-1\ted\t",
		"ii\tat\t3.2.5-1\tat\t",
		"ii\tapr\t1.7.0-8\tapr\t",
		"ii\tdd\t1.0-1\tdd\t",
	}, "\n") + "\n"

	var pkgs []PackageRef
	seenIdx := make(map[string]int)
	add := func(p PackageRef) {
		key := p.Ecosystem + ":" + p.Name + "@" + p.Version
		if idx, ok := seenIdx[key]; ok {
			if p.Exposed && !pkgs[idx].Exposed {
				pkgs[idx].Exposed = true
				pkgs[idx].Service = p.Service
			}
			return
		}
		seenIdx[key] = len(pkgs)
		pkgs = append(pkgs, p)
	}

	parseDPKGQueryOutput([]byte(raw), "Ubuntu:22.04:LTS", ports, add)

	byName := make(map[string]PackageRef, len(pkgs))
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if _, ok := byName["openssl-old"]; ok {
		t.Fatalf("removed-not-purged (rc) package should be excluded")
	}
	if _, ok := byName["libssl3"]; ok {
		t.Fatalf("binary package libssl3 should be queried by source package openssl")
	}
	if p, ok := byName["openssl"]; !ok || p.Version != "3.0.2-0ubuntu1.18" {
		t.Fatalf("expected source package openssl, got %+v", byName)
	}
	if p, ok := byName["openssh"]; !ok || !p.Exposed || p.Service != "sshd" {
		t.Fatalf("expected merged Exposed=true for source package openssh, got %+v", p)
	}
	for _, shortPkg := range []string{"ed", "at", "apr", "dd"} {
		if p := byName[shortPkg]; p.Exposed {
			t.Errorf("short package %q falsely matched public service %q", shortPkg, p.Service)
		}
	}
}

func TestParseAPKInfoOutputAndAlpineEcosystem(t *testing.T) {
	osRel := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(osRel, []byte("ID=alpine\nVERSION_ID=3.20.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eco := detectAlpineEcosystem(osRel)
	if eco != "Alpine:v3.20" {
		t.Fatalf("detectAlpineEcosystem = %q, want Alpine:v3.20", eco)
	}

	raw := "openssl-3.1.4-r5\nmusl-utils-1.2.4_git20230717-r4\nnginx-1.24.0-r15\n"
	var got []PackageRef
	parseAPKInfoOutput([]byte(raw), eco, []core.PortExposure{{ProcessName: "nginx", Public: true}}, func(p PackageRef) {
		got = append(got, p)
	})
	if len(got) != 3 {
		t.Fatalf("expected 3 apk packages, got %+v", got)
	}
	if got[0].Name != "openssl" || got[0].Version != "3.1.4-r5" || got[0].Ecosystem != "Alpine:v3.20" {
		t.Fatalf("unexpected apk[0]: %+v", got[0])
	}
	if got[1].Name != "musl-utils" || got[1].Version != "1.2.4_git20230717-r4" {
		t.Fatalf("unexpected apk[1]: %+v", got[1])
	}
	if got[2].Name != "nginx" || !got[2].Exposed {
		t.Fatalf("unexpected apk[2]: %+v", got[2])
	}
}

func TestEnrichOSVStubsCacheReuseExposedPriorityAndModifiedInvalidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var modifiedRev atomic.Int32
	modifiedRev.Store(1)
	var detailHits atomic.Int32
	var exposedHits atomic.Int32

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rev := modifiedRev.Load()
		modStr := fmt.Sprintf("2026-01-0%dT00:00:00Z", rev)
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []osvQueryItem `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				id := fmt.Sprintf("UBUNTU-CVE-2026-%04d", i+1)
				if q.Package.Name == "exposed-pkg" {
					id = "UBUNTU-CVE-2026-9999"
				}
				results[i] = map[string]any{
					"vulns": []any{map[string]string{"id": id, "modified": modStr}},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			detailHits.Add(1)
			if id == "UBUNTU-CVE-2026-9999" {
				exposedHits.Add(1)
			}
			fixed := ""
			if rev >= 2 {
				fixed = "2.0.0"
			}
			aff := []any{}
			if fixed != "" {
				aff = append(aff, map[string]any{
					"ranges": []any{map[string]any{"events": []any{map[string]string{"fixed": fixed}}}},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       id,
				"modified": modStr,
				"summary":  "detail " + id,
				"affected": aff,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer osvSrv.Close()

	// maxVulnDetailFetch+10 local packages BEFORE 1 exposed package at the end.
	localCount := maxVulnDetailFetch + 10
	pkgs := make([]PackageRef, 0, localCount+1)
	for i := 0; i < localCount; i++ {
		pkgs = append(pkgs, PackageRef{Name: fmt.Sprintf("aaa-%03d", i), Version: "1.0.0", Ecosystem: "Ubuntu:22.04:LTS"})
	}
	pkgs = append(pkgs, PackageRef{Name: "exposed-pkg", Version: "1.0.0", Ecosystem: "Ubuntu:22.04:LTS", Exposed: true})

	vc := NewVulnsCollector("n1", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vc)

	// Include a high-index ID in kevSet to confirm UBUNTU- prefix stripping & KEV prioritization.
	kevIdx := localCount - 5 // 0-indexed
	kevCVE := fmt.Sprintf("CVE-2026-%04d", kevIdx+1)
	kevSet := map[string]struct{}{
		kevCVE:          {},
		"CVE-2026-9999": {},
	}

	// Poll 1: exposed-pkg MUST be fetched despite being beyond the cap.
	f1, err := vc.QueryOSVBatch(ctx, pkgs, kevSet)
	if err != nil {
		t.Fatal(err)
	}
	if exposedHits.Load() != 1 {
		t.Fatalf("expected exposed package stub prioritized on poll 1, exposedHits=%d", exposedHits.Load())
	}
	if detailHits.Load() != maxVulnDetailFetch {
		t.Fatalf("expected %d detail fetches on poll 1, got %d", maxVulnDetailFetch, detailHits.Load())
	}
	var foundKEV *core.VulnFinding
	for i := range f1 {
		if f1[i].CVE == kevCVE {
			foundKEV = &f1[i]
			break
		}
	}
	if foundKEV == nil || !foundKEV.KEV {
		t.Fatalf("expected UBUNTU-%s to normalize & match KEV, got %+v", kevCVE, foundKEV)
	}

	// Poll 2 (same Modified): cached entries must NOT consume budget; only remaining 11 uncached stubs fetched!
	detailHits.Store(0)
	if _, err := vc.QueryOSVBatch(ctx, pkgs, kevSet); err != nil {
		t.Fatal(err)
	}
	if detailHits.Load() != 11 {
		t.Fatalf("expected 11 remaining uncached stubs fetched on poll 2 (cache reused), got %d", detailHits.Load())
	}

	// Poll 3 (Modified bumped): cache invalidated, exposed-pkg refetched with new patch version "2.0.0"!
	modifiedRev.Store(2)
	f3, err := vc.QueryOSVBatch(ctx, pkgs, kevSet)
	if err != nil {
		t.Fatal(err)
	}
	var foundExposed *core.VulnFinding
	for i := range f3 {
		if f3[i].Pkg == "exposed-pkg" {
			foundExposed = &f3[i]
			break
		}
	}
	if exposedHits.Load() != 2 || foundExposed == nil || !foundExposed.PatchAvailable || foundExposed.PatchVersion != "2.0.0" {
		t.Fatalf("expected Modified change to invalidate cache and pick up patch 2.0.0, exposedHits=%d finding=%+v", exposedHits.Load(), foundExposed)
	}
}

func TestOSVDebianUrgencyWithdrawnSemverBranchesAndGoReplace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []any{
				// pkg 0: Debian urgency=high + a withdrawn advisory that must be skipped
				map[string]any{
					"vulns": []any{
						map[string]any{
							"id":        "DEBIAN-CVE-2025-0000",
							"withdrawn": "2025-10-01T00:00:00Z",
							"summary":   "Rejected CVE",
						},
						map[string]any{
							"id":       "DSA-5555-1",
							"upstream": []string{"DEBIAN-CVE-2025-5555"},
							"summary":  "Debian urgency advisory",
							"affected": []any{
								map[string]any{
									"package":            map[string]string{"name": "libfoo", "ecosystem": "Debian:12"},
									"ecosystem_specific": map[string]string{"urgency": "high"},
								},
								map[string]any{
									"package":            map[string]string{"name": "libfoo", "ecosystem": "Debian:11"},
									"ecosystem_specific": map[string]string{"urgency": "unimportant"},
								},
							},
						},
					},
				},
				// pkg 1: Go stdlib 1.22.3 with multi-branch SEMVER ranges (1.21.11 and 1.22.4)
				map[string]any{
					"vulns": []any{
						map[string]any{
							"id":      "GO-2025-1111",
							"summary": "Go stdlib multi-branch",
							"affected": []any{
								map[string]any{
									"package": map[string]string{"name": "stdlib", "ecosystem": "Go"},
									"ranges": []any{
										map[string]any{
											"type": "SEMVER",
											"events": []any{
												map[string]string{"introduced": "0"},
												map[string]string{"fixed": "1.21.11"},
												map[string]string{"introduced": "1.22.0"},
												map[string]string{"fixed": "1.22.4"},
												map[string]string{"introduced": "1.23.0"},
											},
										},
									},
								},
							},
						},
					},
				},
				// pkg 2: Go stdlib 1.23.1 on unfixed branch -> must NOT suggest 1.21.11 or 1.22.4
				map[string]any{
					"vulns": []any{
						map[string]any{
							"id":      "GO-2025-2222",
							"summary": "Go stdlib multi-branch",
							"affected": []any{
								map[string]any{
									"package": map[string]string{"name": "stdlib", "ecosystem": "Go"},
									"ranges": []any{
										map[string]any{
											"type": "SEMVER",
											"events": []any{
												map[string]string{"introduced": "0"},
												map[string]string{"fixed": "1.21.11"},
												map[string]string{"introduced": "1.22.0"},
												map[string]string{"fixed": "1.22.4"},
												map[string]string{"introduced": "1.23.0"},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer osvSrv.Close()

	vc := NewVulnsCollector("deb-node", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vc)

	pkgs := []PackageRef{
		{Name: "libfoo", Version: "1.0-1", Ecosystem: "Debian:12"},
		{Name: "stdlib", Version: "1.22.3", Ecosystem: "Go"},
		{Name: "stdlib", Version: "1.23.1", Ecosystem: "Go"},
	}
	findings, err := vc.QueryOSVBatch(ctx, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (withdrawn skipped), got %d: %+v", len(findings), findings)
	}
	if findings[0].CVE != "CVE-2025-5555" || findings[0].CVSS != 7.5 {
		t.Fatalf("expected normalized CVE-2025-5555 with Debian urgency high=7.5, got %+v", findings[0])
	}
	if !findings[1].PatchAvailable || findings[1].PatchVersion != "1.22.4" {
		t.Fatalf("expected Go 1.22.3 patch version 1.22.4 (not 1.21.11), got avail=%v ver=%q", findings[1].PatchAvailable, findings[1].PatchVersion)
	}
	if findings[2].PatchAvailable || findings[2].PatchVersion != "" {
		t.Fatalf("expected Go 1.23.1 unfixed branch to have no patch, got avail=%v ver=%q", findings[2].PatchAvailable, findings[2].PatchVersion)
	}

	// Verify parseQualitativeSeverity maps unimportant -> 1.0.
	if got := parseQualitativeSeverity("unimportant"); got != 1.0 {
		t.Fatalf("parseQualitativeSeverity(unimportant) = %.1f, want 1.0", got)
	}

	// Verify extractGoModuleRefs honors dep.Replace.
	bi := &debug.BuildInfo{
		GoVersion: "go1.22.3",
		Deps: []*debug.Module{
			{
				Path:    "example.com/vuln",
				Version: "v1.0.0",
				Replace: &debug.Module{Path: "example.com/patched", Version: "v1.2.3"},
			},
		},
	}
	refs := extractGoModuleRefs(bi, 1.0)
	if len(refs) != 2 || refs[1].Name != "example.com/patched" || refs[1].Version != "v1.2.3" {
		t.Fatalf("expected dep.Replace honored in extractGoModuleRefs, got %+v", refs)
	}
}

func TestEnrichOSVStubsPrioritizesExposedListeningAndGHSAGOCVEAheadOfDistroStubs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var mu sync.Mutex
	fetched := make(map[string]bool)

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []osvQueryItem `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				var id string
				switch q.Package.Name {
				case "exposed-web":
					id = "UBUNTU-CVE-2026-5001"
				case "internal-api":
					id = "DSA-9901-1"
				case "ghsa-unexposed-lib":
					id = "GHSA-aaaa-bbbb-cccc"
				case "go-unexposed-mod":
					id = "GO-2026-7777"
				case "cve-unexposed-lib":
					id = "CVE-2026-7778"
				default:
					// High-value AND regular unexposed distro-only stubs (not in kevSet).
					id = fmt.Sprintf("UBUNTU-CVE-2026-%04d", i+1)
				}
				// Real OSV querybatch returns only {id, modified} stubs WITHOUT aliases.
				results[i] = map[string]any{
					"vulns": []any{map[string]string{"id": id, "modified": "2026-12-20T00:00:00Z"}},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			mu.Lock()
			fetched[id] = true
			mu.Unlock()

			payload := map[string]any{
				"id":       id,
				"modified": "2026-12-20T00:00:00Z",
				"summary":  "detail " + id,
			}
			switch id {
			case "GHSA-aaaa-bbbb-cccc":
				payload["aliases"] = []string{"CVE-2026-9001"} // Hidden KEV alias!
			case "GO-2026-7777":
				payload["aliases"] = []string{"CVE-2026-9002"} // Hidden KEV alias!
			}
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer osvSrv.Close()

	// Put 270 unexposed distro-only stubs FIRST (including 150 high-value unexposed linux/openssl
	// distro stubs!) so they exceed the 250-fetch cap before the tail packages appear.
	pkgs := make([]PackageRef, 0, maxVulnDetailFetch+30)
	for i := 0; i < 150; i++ {
		pkgs = append(pkgs, PackageRef{
			Name:      fmt.Sprintf("linux-image-%03d", i),
			Version:   "6.8.0-1",
			Ecosystem: "Ubuntu:24.04:LTS",
		})
	}
	for i := 0; i < 120; i++ {
		pkgs = append(pkgs, PackageRef{
			Name:      fmt.Sprintf("misc-distro-%03d", i),
			Version:   "1.0.0",
			Ecosystem: "Ubuntu:24.04:LTS",
		})
	}
	pkgs = append(pkgs,
		PackageRef{Name: "exposed-web", Version: "1.24.0", Ecosystem: "Ubuntu:24.04:LTS", Service: "nginx", Exposed: true},
		PackageRef{Name: "internal-api", Version: "1.0.0", Ecosystem: "Debian:12", Service: "api-server", Exposed: false},
		PackageRef{Name: "ghsa-unexposed-lib", Version: "2.1.0", Ecosystem: "npm"},
		PackageRef{Name: "go-unexposed-mod", Version: "v1.4.0", Ecosystem: "Go"},
		PackageRef{Name: "cve-unexposed-lib", Version: "3.0.0", Ecosystem: "PyPI"},
	)

	vc := NewVulnsCollector("node-osv-prio", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	vc.SetEndpoints(osvSrv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vc)

	// KEV set contains the CVE aliases hidden inside GHSA-aaaa-bbbb-cccc and GO-2026-7777.
	kevSet := map[string]struct{}{
		"CVE-2026-9001": {},
		"CVE-2026-9002": {},
	}

	findings, err := vc.QueryOSVBatch(ctx, pkgs, kevSet)
	if err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(fetched) != maxVulnDetailFetch {
		t.Fatalf("expected exactly %d detail fetches under cap, got %d", maxVulnDetailFetch, len(fetched))
	}
	for _, wantID := range []string{
		"UBUNTU-CVE-2026-5001", // exposed
		"DSA-9901-1",           // listening process
		"GHSA-aaaa-bbbb-cccc",  // GHSA-* hidden KEV alias
		"GO-2026-7777",         // GO-* hidden KEV alias
		"CVE-2026-7778",        // canonical CVE-*
	} {
		if !fetched[wantID] {
			t.Errorf("expected prioritized stub %q to be fetched within 250-fetch cap (starved by unexposed distro stubs)", wantID)
		}
	}

	// Confirm the enriched GHSA-* and GO-* findings resolved their hidden KEV aliases!
	byPkg := make(map[string]core.VulnFinding, len(findings))
	for _, f := range findings {
		byPkg[f.Pkg] = f
	}
	if f := byPkg["ghsa-unexposed-lib"]; !f.KEV || f.CVE != "CVE-2026-9001" {
		t.Fatalf("expected GHSA-* stub to resolve KEV alias CVE-2026-9001, got %+v", f)
	}
	if f := byPkg["go-unexposed-mod"]; !f.KEV || f.CVE != "CVE-2026-9002" {
		t.Fatalf("expected GO-* stub to resolve KEV alias CVE-2026-9002, got %+v", f)
	}
}

func TestVulnsCollectMultiScanCacheConvergenceAndRestartPersistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var detailHits atomic.Int32
	giantDetails := strings.Repeat("kernel-usn-cve-entry ", 160000) // ~3.3 MiB (> old 2 MiB cap!)
	longSummary := strings.Repeat("S", 500)

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{"cveID": "CVE-2026-0001"}},
		})
	}))
	defer kevSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []osvQueryItem `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range req.Queries {
				id := fmt.Sprintf("UBUNTU-CVE-2026-%04d", i+1)
				results[i] = map[string]any{
					"vulns": []any{map[string]string{"id": id, "modified": "2026-12-20T00:00:00Z"}},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			detailHits.Add(1)
			payload := map[string]any{
				"id":       id,
				"modified": "2026-12-20T00:00:00Z",
				"summary":  "advisory " + id,
				"severity": []map[string]string{
					{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				},
				"affected": []any{
					map[string]any{
						"package": map[string]string{"name": "pkg", "ecosystem": "Ubuntu:24.04:LTS"},
						"ranges": []any{
							map[string]any{
								"type": "ECOSYSTEM",
								"events": []any{
									map[string]string{"introduced": "0"},
									map[string]string{"fixed": "2.0.0-1ubuntu1"},
								},
							},
						},
					},
				},
			}
			if id == "UBUNTU-CVE-2026-0001" {
				// >3 MiB body + 500-byte summary: verifies 16 MiB detail read limit AND compact <=240B storage.
				payload["summary"] = longSummary
				payload["details"] = giantDetails
			}
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer osvSrv.Close()

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "vulns-cache.json")
	sentinelCache := `[{"id":"sentinel:CVE-2020-0001:keep@1.0","cve":"CVE-2020-0001","pkg":"keep","version":"1.0"}]`
	if err := os.WriteFile(cachePath, []byte(sentinelCache), 0o600); err != nil {
		t.Fatal(err)
	}

	totalPkgs := maxVulnDetailFetch + 15
	pkgs := make([]PackageRef, totalPkgs)
	for i := 0; i < totalPkgs; i++ {
		pkgs[i] = PackageRef{
			Name:      fmt.Sprintf("pkg-%04d", i),
			Version:   "1.0.0-1ubuntu1",
			Ecosystem: "Ubuntu:24.04:LTS",
			Exposed:   i == 0,
		}
	}

	// Scan 1 through vc1.Collect(ctx): hits 250-fetch cap -> partial, must NOT overwrite vulns-cache.json,
	// must NOT wipe c.vulnCache, and MUST persist compact osv-detail-cache.json (0600).
	vc1 := NewVulnsCollector("node-conv", time.Hour, cachePath)
	vc1.SetEndpoints(osvSrv.URL+"/v1/querybatch", kevSrv.URL)
	testAllowLoopbackVulnsClient(vc1)
	vc1.SetInventoryFunc(func(ctx context.Context) []PackageRef { return pkgs })

	sigs1, err := vc1.Collect(ctx)
	if err != nil {
		t.Fatalf("Scan 1 Collect failed: %v", err)
	}
	if vc1.LastScanComplete() {
		t.Fatalf("expected LastScanComplete()==false when truncated at maxVulnDetailFetch=%d", maxVulnDetailFetch)
	}
	if detailHits.Load() != maxVulnDetailFetch {
		t.Fatalf("Scan 1 detailHits=%d, want %d", detailHits.Load(), maxVulnDetailFetch)
	}
	// Sentinel vulns-cache.json must remain untouched on partial scan!
	rawCache, err := os.ReadFile(cachePath)
	if err != nil || string(rawCache) != sentinelCache {
		t.Fatalf("partial scan overwrote vulns-cache.json: got=%q err=%v", string(rawCache), err)
	}
	// Check osv-detail-cache.json exists with 0600 perms and compact entries (summary <= 240B, details empty).
	detailPath := filepath.Join(dir, vulnDetailCacheFilename)
	fi, err := os.Stat(detailPath)
	if err != nil {
		t.Fatalf("expected osv-detail-cache.json persisted on disk: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("osv-detail-cache.json perms = %o, want 0600", fi.Mode().Perm())
	}
	vc1.mu.RLock()
	cachedBig, ok := vc1.vulnCache["UBUNTU-CVE-2026-0001"]
	inMemCount := len(vc1.vulnCache)
	vc1.mu.RUnlock()
	if inMemCount != maxVulnDetailFetch || !ok {
		t.Fatalf("expected c.vulnCache retained (%d entries) with UBUNTU-CVE-2026-0001 after Collect, got len=%d ok=%v", maxVulnDetailFetch, inMemCount, ok)
	}
	if len(cachedBig.Summary) > vulnMaxSummaryBytes || cachedBig.Details != "" {
		t.Fatalf("expected compact cache entry (summary<=%d, details empty), got summary=%d details=%d", vulnMaxSummaryBytes, len(cachedBig.Summary), len(cachedBig.Details))
	}
	// Verify aggregateSignals contains 16-char hex digest.
	if len(sigs1) == 0 {
		t.Fatalf("expected signals emitted on Scan 1")
	}
	digest1, _ := sigs1[0].RawData["digest"].(string)
	if len(digest1) != 16 {
		t.Fatalf("expected 16-char hex digest in signal RawData, got %q", digest1)
	}

	// Scan 2 using a BRAND NEW VulnsCollector pointing to the same cachePath (simulating restart!):
	// must load 250 cached details from osv-detail-cache.json and fetch ONLY the remaining 15 stubs!
	detailHits.Store(0)
	vc2 := NewVulnsCollector("node-conv", time.Hour, cachePath)
	vc2.SetEndpoints(osvSrv.URL+"/v1/querybatch", kevSrv.URL)
	testAllowLoopbackVulnsClient(vc2)
	vc2.SetInventoryFunc(func(ctx context.Context) []PackageRef { return pkgs })

	if _, err := vc2.Collect(ctx); err != nil {
		t.Fatalf("Scan 2 Collect failed: %v", err)
	}
	if detailHits.Load() != 15 {
		t.Fatalf("Scan 2 on fresh collector fetched %d details, want 15 (250 reused from disk cache)", detailHits.Load())
	}
	if !vc2.LastScanComplete() {
		t.Fatalf("expected LastScanComplete()==true after converging past 250 cap")
	}
	if got := len(vc2.LatestVulns()); got != totalPkgs {
		t.Fatalf("expected all %d findings after convergence, got %d", totalPkgs, got)
	}
	// Now vulns-cache.json MUST be updated with all 265 findings!
	loaded := vc2.loadCache()
	if len(loaded) != totalPkgs {
		t.Fatalf("expected vulns-cache.json saved with %d findings after complete scan, got %d", totalPkgs, len(loaded))
	}

	// Verify digest changes when a new CVE enters the same severity bucket.
	sBefore := vc2.aggregateSignals([]core.VulnFinding{
		{CVE: "CVE-2026-0001", Pkg: "openssl", Version: "1.0", KEV: true, Exposed: true},
		{CVE: "CVE-2026-0002", Pkg: "nginx", Version: "1.0", KEV: true, Exposed: true},
	}, time.Now().UTC())
	sAfter := vc2.aggregateSignals([]core.VulnFinding{
		{CVE: "CVE-2026-0001", Pkg: "openssl", Version: "1.0", KEV: true, Exposed: true},
		{CVE: "CVE-2026-0002", Pkg: "nginx", Version: "1.0", KEV: true, Exposed: true},
		{CVE: "CVE-2026-0003", Pkg: "curl", Version: "1.0", KEV: true, Exposed: true},
	}, time.Now().UTC())
	if sBefore[0].RawData["digest"] == sAfter[0].RawData["digest"] {
		t.Fatalf("expected signal digest to change when new Critical CVE added, both=%v", sBefore[0].RawData["digest"])
	}
}

func TestVulnsCollectPartialFailuresPreserveCacheAndMarkIncomplete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	seedCache := func(t *testing.T) (string, string) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "vulns-cache.json")
		raw := `[{"id":"n1:CVE-2025-9999:openssl@3.0.1","node_id":"n1","cve":"CVE-2025-9999","pkg":"openssl","version":"3.0.1"}]`
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return p, raw
	}

	assertCacheUnchanged := func(t *testing.T, path, want string) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read cache: %v", err)
		}
		if string(got) != want {
			t.Fatalf("vulns-cache.json was overwritten on partial/failed scan!\ngot:  %s\nwant: %s", string(got), want)
		}
	}

	t.Run("batch HTTP 429 falls back to stale cache with LastScanComplete=false", func(t *testing.T) {
		cachePath, wantRaw := seedCache(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		vc := NewVulnsCollector("n1", time.Hour, cachePath)
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		testAllowLoopbackVulnsClient(vc)
		vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
			return []PackageRef{{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu:22.04:LTS"}}
		})
		sigs, err := vc.Collect(ctx)
		if err != nil || sigs != nil {
			t.Fatalf("expected stale cache fallback (nil, nil), got sigs=%v err=%v", sigs, err)
		}
		if vc.LastScanComplete() {
			t.Fatalf("expected LastScanComplete()==false on stale cache fallback")
		}
		if len(vc.LatestVulns()) != 1 || vc.LatestVulns()[0].CVE != "CVE-2025-9999" {
			t.Fatalf("expected cached finding loaded on fallback, got %+v", vc.LatestVulns())
		}
		assertCacheUnchanged(t, cachePath, wantRaw)
	})

	t.Run("detail fetch HTTP 429 marks partial and preserves vulns-cache.json", func(t *testing.T) {
		cachePath, wantRaw := seedCache(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": []any{
						map[string]any{"vulns": []any{map[string]string{"id": "GHSA-1111-2222-3333", "modified": "2026-01-01T00:00:00Z"}}},
						map[string]any{"vulns": []any{map[string]string{"id": "GHSA-4444-5555-6666", "modified": "2026-01-01T00:00:00Z"}}},
					},
				})
			case "/v1/vulns/GHSA-1111-2222-3333":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "GHSA-1111-2222-3333", "summary": "ok"})
			case "/v1/vulns/GHSA-4444-5555-6666":
				w.WriteHeader(http.StatusTooManyRequests)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		vc := NewVulnsCollector("n1", time.Hour, cachePath)
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		testAllowLoopbackVulnsClient(vc)
		vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
			return []PackageRef{
				{Name: "a", Version: "1.0", Ecosystem: "Go", Exposed: true},
				{Name: "b", Version: "1.0", Ecosystem: "Go"},
			}
		})
		if _, err := vc.Collect(ctx); err != nil {
			t.Fatalf("Collect returned unexpected error: %v", err)
		}
		if vc.LastScanComplete() {
			t.Fatalf("expected LastScanComplete()==false on detail fetch 429")
		}
		assertCacheUnchanged(t, cachePath, wantRaw)
	})

	t.Run("pagination error on page 2 marks partial and preserves vulns-cache.json", func(t *testing.T) {
		cachePath, wantRaw := seedCache(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var req struct {
				Queries []osvQueryItem `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.Queries) > 0 && req.Queries[0].PageToken != "" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					map[string]any{
						"vulns":           []any{map[string]any{"id": "CVE-2026-1001", "summary": "page1"}},
						"next_page_token": "tok-2",
					},
				},
			})
		}))
		defer srv.Close()

		vc := NewVulnsCollector("n1", time.Hour, cachePath)
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		testAllowLoopbackVulnsClient(vc)
		vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
			return []PackageRef{{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu:22.04:LTS"}}
		})
		if _, err := vc.Collect(ctx); err != nil {
			t.Fatalf("Collect error: %v", err)
		}
		if vc.LastScanComplete() {
			t.Fatalf("expected LastScanComplete()==false on pagination error")
		}
		assertCacheUnchanged(t, cachePath, wantRaw)
	})

	t.Run("hitting maxOSVBatchPages with remaining token marks partial", func(t *testing.T) {
		cachePath, wantRaw := seedCache(t)
		var pageNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			n := pageNum.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					map[string]any{
						"vulns":           []any{map[string]any{"id": fmt.Sprintf("CVE-2026-%04d", n), "summary": "paged"}},
						"next_page_token": fmt.Sprintf("tok-%d", n+1),
					},
				},
			})
		}))
		defer srv.Close()

		vc := NewVulnsCollector("n1", time.Hour, cachePath)
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		testAllowLoopbackVulnsClient(vc)
		vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
			return []PackageRef{{Name: "linux", Version: "6.8.0", Ecosystem: "Ubuntu:24.04:LTS"}}
		})
		if _, err := vc.Collect(ctx); err != nil {
			t.Fatalf("Collect error: %v", err)
		}
		if vc.LastScanComplete() {
			t.Fatalf("expected LastScanComplete()==false when maxOSVBatchPages cap hit with remaining NextPageToken")
		}
		assertCacheUnchanged(t, cachePath, wantRaw)
	})

	t.Run("mismatched resp.Results length marks partial", func(t *testing.T) {
		cachePath, wantRaw := seedCache(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			// 2 packages sent, only 1 result returned!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					map[string]any{"vulns": []any{}},
				},
			})
		}))
		defer srv.Close()

		vc := NewVulnsCollector("n1", time.Hour, cachePath)
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		testAllowLoopbackVulnsClient(vc)
		vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
			return []PackageRef{
				{Name: "a", Version: "1.0", Ecosystem: "Debian:12"},
				{Name: "b", Version: "1.0", Ecosystem: "Debian:12"},
			}
		})
		if _, err := vc.Collect(ctx); err != nil {
			t.Fatalf("Collect error: %v", err)
		}
		if vc.LastScanComplete() {
			t.Fatalf("expected LastScanComplete()==false when len(resp.Results) != len(chunk)")
		}
		assertCacheUnchanged(t, cachePath, wantRaw)
	})

	t.Run("explicitly clean 0-finding complete scan sets LastScanComplete=true and updates cache", func(t *testing.T) {
		cachePath, _ := seedCache(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []any{
					map[string]any{"vulns": []any{}},
					map[string]any{"vulns": []any{}},
				},
			})
		}))
		defer srv.Close()

		vc := NewVulnsCollector("n1", time.Hour, cachePath)
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		testAllowLoopbackVulnsClient(vc)
		vc.SetInventoryFunc(func(ctx context.Context) []PackageRef {
			return []PackageRef{
				{Name: "a", Version: "1.0", Ecosystem: "Debian:12"},
				{Name: "b", Version: "1.0", Ecosystem: "Debian:12"},
			}
		})
		if _, err := vc.Collect(ctx); err != nil {
			t.Fatalf("Collect error: %v", err)
		}
		if !vc.LastScanComplete() {
			t.Fatalf("expected LastScanComplete()==true for clean complete scan")
		}
		if got := vc.loadCache(); len(got) != 0 {
			t.Fatalf("expected clean complete scan to clear old cached vulns, got %+v", got)
		}
	})
}

func TestVulnsKEVPersistenceFallbackAcrossRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var kevFail atomic.Bool
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if kevFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{"cveID": "CVE-2026-4444"}},
		})
	}))
	defer kevSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []any{
				map[string]any{
					"vulns": []any{
						map[string]any{
							"id":      "UBUNTU-CVE-2026-4444",
							"summary": "Actively exploited vuln",
						},
					},
				},
			},
		})
	}))
	defer osvSrv.Close()

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "vulns-cache.json")
	pkgs := []PackageRef{{Name: "openssl", Version: "3.0.13-0ubuntu3.1", Ecosystem: "Ubuntu:24.04:LTS", Exposed: true}}

	// Scan 1: CISA KEV succeeds and persists cisa-kev.json (0600).
	vc1 := NewVulnsCollector("node-kev", time.Hour, cachePath)
	vc1.SetEndpoints(osvSrv.URL+"/v1/querybatch", kevSrv.URL)
	testAllowLoopbackVulnsClient(vc1)
	vc1.SetInventoryFunc(func(ctx context.Context) []PackageRef { return pkgs })
	if _, err := vc1.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if vs := vc1.LatestVulns(); len(vs) != 1 || !vs[0].KEV {
		t.Fatalf("Scan 1 expected KEV=true, got %+v", vs)
	}
	kevPath := filepath.Join(dir, vulnKEVCacheFilename)
	fi, err := os.Stat(kevPath)
	if err != nil {
		t.Fatalf("expected cisa-kev.json persisted: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("cisa-kev.json perms = %o, want 0600", fi.Mode().Perm())
	}

	// Scan 2: Fresh collector (simulating restart) while CISA KEV returns 503.
	// Must fall back to persisted cisa-kev.json instead of wiping KEV: false!
	kevFail.Store(true)
	vc2 := NewVulnsCollector("node-kev", time.Hour, cachePath)
	vc2.SetEndpoints(osvSrv.URL+"/v1/querybatch", kevSrv.URL)
	testAllowLoopbackVulnsClient(vc2)
	vc2.SetInventoryFunc(func(ctx context.Context) []PackageRef { return pkgs })
	sigs, err := vc2.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if vs := vc2.LatestVulns(); len(vs) != 1 || !vs[0].KEV {
		t.Fatalf("Scan 2 after restart+KEV outage wiped KEV! got %+v", vs)
	}
	if len(sigs) != 1 || sigs[0].Severity != core.SeverityCritical {
		t.Fatalf("expected Critical exposed KEV signal preserved via disk KEV fallback, got %+v", sigs)
	}
}

func TestVulnsVersionComparatorsAndEcosystemRanges(t *testing.T) {
	dpkgCases := []struct {
		a, b string
		want int
	}{
		{"1:9.6p1~rc1", "1:9.6p1", -1},
		{"3.0.13-0ubuntu3.1~22.04.1", "3.0.13-0ubuntu3.1", -1},
		{"2.4.57-1+deb12u5", "2.4.57-1+deb12u1", 1},
		{"2.4.57-1+esm5", "2.4.57-1+esm1", 1},
		{"2.4.57-1+esm1", "2.4.57-1", 1},
		{"3.0.13-0ubuntu3.16", "3.0.13-0ubuntu3.9", 1},
		{"2.35-0ubuntu3.11", "2.35-0ubuntu3.2", 1},
		{"1.0~~", "1.0~", -1},
		{"1.0~", "1.0", -1},
		{"1.0a", "1.0+1", -1}, // letters < non-letters in dpkg
		{"2:1.0-1", "1:9.9-9", 1},
		{"1.0-0", "1.0", 0},
	}
	for _, tc := range dpkgCases {
		got := comparePkgVersion(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("comparePkgVersion(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		rev := comparePkgVersion(tc.b, tc.a)
		if rev != -tc.want {
			t.Errorf("comparePkgVersion(%q, %q) antisymmetry = %d, want %d", tc.b, tc.a, rev, -tc.want)
		}
	}

	semverCases := []struct {
		a, b string
		want int
	}{
		{"v1.0.0-rc.10", "v1.0.0-rc.2", 1},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", -1},
		{"v1.0.0-rc.1", "v1.0.0", -1},
		{"1.23.0-rc.1", "1.23.0", -1},
		{"1.22.5", "1.22.5+build99", 0},
	}
	for _, tc := range semverCases {
		got, ok := compareSemver(tc.a, tc.b)
		if !ok || got != tc.want {
			t.Errorf("compareSemver(%q, %q) = (%d, %v), want (%d, true)", tc.a, tc.b, got, ok, tc.want)
		}
		if ecoGot := vulnCompareEcosystemVersion("Go", tc.a, tc.b); ecoGot != tc.want {
			t.Errorf("vulnCompareEcosystemVersion(Go, %q, %q) = %d, want %d", tc.a, tc.b, ecoGot, tc.want)
		}
	}

	rpmCases := []struct {
		a, b string
		want int
	}{
		{"1:3.0.7-27.el9", "3.0.7-27.el9", 1},
		{"0:3.0.7-27.el9", "3.0.7-27.el9", 0},
		{"1.0~rc1-1.el9", "1.0-1.el9", -1},
		{"1.0^20240101-1.el9", "1.0-1.el9", 1},
		{"1.0^20240101-1.el9", "1.0.1-1.el9", -1},
		{"3.0.7-27.el9", "3.0.7-9.el9", 1},
		{"1.0-2.el9", "1.0-a.el9", 1},
	}
	for _, tc := range rpmCases {
		got := vulnCompareEcosystemVersion("Rocky Linux:9", tc.a, tc.b)
		if got != tc.want {
			t.Errorf("rpmCompareVersion(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		rev := vulnCompareEcosystemVersion("Rocky Linux:9", tc.b, tc.a)
		if rev != -tc.want {
			t.Errorf("rpmCompareVersion(%q, %q) antisymmetry = %d, want %d", tc.b, tc.a, rev, -tc.want)
		}
	}

	// firstFixedInAffected MUST evaluate ECOSYSTEM ranges and NOT return downgrade fixes (fixed <= pkgVersion).
	var debAff osvAffected
	debAff.Package.Name = "apache2"
	debAff.Package.Ecosystem = "Debian:12"
	debAff.Ranges = []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	}{
		{
			Type: "ECOSYSTEM",
			Events: []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			}{
				{Introduced: "0"},
				{Fixed: "2.4.57-1+deb12u5"},
			},
		},
	}
	if fix := firstFixedInAffected(debAff, "2.4.57-1+deb12u1"); fix != "2.4.57-1+deb12u5" {
		t.Fatalf("expected upgrade fix 2.4.57-1+deb12u5, got %q", fix)
	}
	if fix := firstFixedInAffected(debAff, "2.4.57-1+deb12u5"); fix != "" {
		t.Fatalf("expected no fix when pkgVersion == fixed, got %q", fix)
	}
	if fix := firstFixedInAffected(debAff, "2.4.57-1+deb12u8"); fix != "" {
		t.Fatalf("expected no downgrade fix when pkgVersion > fixed, got %q", fix)
	}

	// Tilde backport version is older than non-tilde fixed version.
	var tildeAff osvAffected
	tildeAff.Package.Ecosystem = "Ubuntu:22.04:LTS"
	tildeAff.Ranges = []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	}{
		{
			Type: "ECOSYSTEM",
			Events: []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			}{
				{Introduced: "0"},
				{Fixed: "3.0.13-0ubuntu3.1"},
			},
		},
	}
	if fix := firstFixedInAffected(tildeAff, "3.0.13-0ubuntu3.1~22.04.1"); fix != "3.0.13-0ubuntu3.1" {
		t.Fatalf("expected tilde backport < fixed to return upgrade 3.0.13-0ubuntu3.1, got %q", fix)
	}

	// RPM epoch range: pkg 1:3.0.7-27.el9 must NOT get downgrade 0:3.0.7-28.el9, MUST get 1:3.0.7-28.el9.
	var rpmAff osvAffected
	rpmAff.Package.Name = "openssl"
	rpmAff.Package.Ecosystem = "Red Hat"
	rpmAff.Ranges = []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	}{
		{
			Type: "ECOSYSTEM",
			Events: []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			}{
				{Introduced: "0"},
				{Fixed: "0:3.0.7-28.el9"},
			},
		},
	}
	if fix := firstFixedInAffected(rpmAff, "1:3.0.7-27.el9"); fix != "" {
		t.Fatalf("expected RPM epoch 1 NOT to accept epoch 0 downgrade fix, got %q", fix)
	}
	rpmAff.Ranges[0].Events[1].Fixed = "1:3.0.7-28.el9"
	if fix := firstFixedInAffected(rpmAff, "1:3.0.7-27.el9"); fix != "1:3.0.7-28.el9" {
		t.Fatalf("expected RPM epoch 1 upgrade fix 1:3.0.7-28.el9, got %q", fix)
	}

	// Ubuntu Pro / ESM: +esm package matches Ubuntu:Pro:20.04:LTS and status.json detection works.
	var proVuln osvVuln
	if err := json.Unmarshal([]byte(`{
		"id": "UBUNTU-CVE-2025-7777",
		"affected": [
			{"package": {"name": "tzdata", "ecosystem": "Ubuntu:Pro:16.04:LTS"}, "ranges": [{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2024a-0ubuntu0.16.04+esm9"}]}]},
			{"package": {"name": "tzdata", "ecosystem": "Ubuntu:Pro:20.04:LTS"}, "ranges": [{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2024a-0ubuntu0.20.04.1+esm5"}]}]}
		]
	}`), &proVuln); err != nil {
		t.Fatal(err)
	}
	if fix := extractOSVPatchVersion(proVuln, PackageRef{Name: "tzdata", Version: "2024a-0ubuntu0.20.04.1+esm1", Ecosystem: "Ubuntu:20.04:LTS"}); fix != "2024a-0ubuntu0.20.04.1+esm5" {
		t.Fatalf("expected +esm pkg to match Ubuntu:Pro:20.04:LTS fix, got %q", fix)
	}
	if fix := extractOSVPatchVersion(proVuln, PackageRef{Name: "tzdata", Version: "2024a-0ubuntu0.20.04.1+esm6", Ecosystem: "Ubuntu:20.04:LTS"}); fix != "" {
		t.Fatalf("expected +esm6 already patched NOT to get +esm5 downgrade, got %q", fix)
	}
	if fix := extractOSVPatchVersion(proVuln, PackageRef{Name: "tzdata", Version: "2023c-0ubuntu0.20.04.1", Ecosystem: "Ubuntu:20.04:LTS"}); fix != "" {
		t.Fatalf("expected non-ESM Ubuntu 20.04 NOT to match Ubuntu:Pro:20.04:LTS, got %q", fix)
	}

	uaStatus := filepath.Join(t.TempDir(), "status.json")
	_ = os.WriteFile(uaStatus, []byte(`{"attached":true,"services":[{"name":"esm-infra","status":"enabled"}]}`), 0o644)
	if !vulnDetectUbuntuPro(uaStatus) {
		t.Fatalf("expected vulnDetectUbuntuPro=true for attached status.json")
	}
	_ = os.WriteFile(uaStatus, []byte(`{"attached":false,"services":[{"name":"esm-infra","status":"disabled"}]}`), 0o644)
	if vulnDetectUbuntuPro(uaStatus) {
		t.Fatalf("expected vulnDetectUbuntuPro=false for detached status.json")
	}
}

func TestVulnsDPKGHeldSourceCapRPMEpochAndAlpineOriginEdge(t *testing.T) {
	// 1. DPKG held ("hi") packages included + unique source-package cap prevents s-z truncation!
	var b strings.Builder
	b.WriteString("hi\tdocker-ce\t5:24.0.9-1~ubuntu.22.04~jammy\tdocker-ce\t5:24.0.9-1~ubuntu.22.04~jammy\n")
	b.WriteString("rc\tremoved-pkg\t1.0-1\tremoved-pkg\t1.0-1\n")
	b.WriteString("iU\tunpacked-pkg\t1.0-1\tunpacked-pkg\t1.0-1\n")
	// Emit 3500 binary rows mapping to only 700 unique source packages (5 binaries per source),
	// followed by "zlib" at the very end! Previously capped at 3000 raw binary rows -> zlib dropped.
	for s := 0; s < 700; s++ {
		for k := 0; k < 5; k++ {
			fmt.Fprintf(&b, "ii\taaa-src%04d-bin%d\t1.0-1\taaa-src%04d\t1.0-1\n", s, k, s)
		}
	}
	b.WriteString("ii\tzlib1g\t1:1.2.11.dfsg-2ubuntu9.2\tzlib\t1:1.2.11.dfsg-2ubuntu9.2\n")
	b.WriteString("ii\tlibssl1.1\t1.1.1f-1ubuntu2.20+esm1\topenssl\t1.1.1f-1ubuntu2.20+esm1\n")

	dpkgByName := make(map[string]PackageRef)
	parseDPKGQueryOutput([]byte(b.String()), "Ubuntu:22.04:LTS", []core.PortExposure{{ProcessName: "docker-proxy", Public: true}}, func(p PackageRef) {
		if prev, ok := dpkgByName[p.Name]; ok {
			p.Exposed = p.Exposed || prev.Exposed
			p.Service = mergeServiceNames(prev.Service, p.Service)
		}
		dpkgByName[p.Name] = p
	})
	if p, ok := dpkgByName["docker-ce"]; !ok || !p.Exposed {
		t.Fatalf("expected held (hi) docker-ce included and marked exposed via docker-proxy, got %+v (ok=%v)", p, ok)
	}
	if _, ok := dpkgByName["removed-pkg"]; ok {
		t.Fatalf("expected rc package excluded")
	}
	if _, ok := dpkgByName["unpacked-pkg"]; ok {
		t.Fatalf("expected iU package excluded")
	}
	if _, ok := dpkgByName["zlib"]; !ok {
		t.Fatalf("expected trailing zlib preserved when counting unique sources (700 < %d), not raw binary rows (3500)", maxInventoryPackages)
	}
	if p := dpkgByName["openssl"]; p.Ecosystem != "Ubuntu:Pro:22.04:LTS" {
		t.Fatalf("expected +esm package promoted to Ubuntu:Pro:22.04:LTS, got %q", p.Ecosystem)
	}

	// 2. RPM 4-column %{EPOCH}\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}
	rpmOut := strings.Join([]string{
		"(none)\tgpg-pubkey\t5a6340b3-6229229e\t(none)",
		"1\topenssl-libs\t3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm",
		"0\tcurl\t7.76.1-29.el9\tcurl-7.76.1-29.el9.src.rpm",
		"(none)\tnginx\t1.24.0-2.el9\tnginx-1.24.0-2.el9.src.rpm",
		"32\tbind-libs\t9.16.23-18.el9\tbind-9.16.23-18.el9.src.rpm",
	}, "\n") + "\n"
	rpmByName := make(map[string]PackageRef)
	parseRPMQueryOutput([]byte(rpmOut), "Rocky Linux:9", []core.PortExposure{{ProcessName: "named", Public: true}}, func(p PackageRef) {
		rpmByName[p.Name] = p
	})
	if rpmByName["openssl-libs"].Version != "1:3.0.7-27.el9" {
		t.Fatalf("expected RPM epoch 1 prepended, got %q", rpmByName["openssl-libs"].Version)
	}
	if rpmByName["curl"].Version != "7.76.1-29.el9" || rpmByName["nginx"].Version != "1.24.0-2.el9" {
		t.Fatalf("expected epoch 0/(none) without prefix, got curl=%q nginx=%q", rpmByName["curl"].Version, rpmByName["nginx"].Version)
	}
	if p := rpmByName["bind-libs"]; p.Version != "32:9.16.23-18.el9" || !p.Exposed {
		t.Fatalf("expected bind-libs epoch 32 and exposed via named->bind alias, got %+v", p)
	}

	// 3. Alpine /lib/apk/db/installed o: origin parsing + Alpine:Edge normalization
	edgeCases := []string{
		"ID=alpine\nVERSION_ID=3.21_alpha20240923\n",
		"ID=alpine\nVERSION_ID=3.21.0_beta1\n",
		"ID=alpine\nVERSION_ID=edge\n",
		"ID=alpine\nPRETTY_NAME=\"Alpine Linux edge\"\n",
	}
	for i, content := range edgeCases {
		p := filepath.Join(t.TempDir(), fmt.Sprintf("os-release-%d", i))
		_ = os.WriteFile(p, []byte(content), 0o644)
		if got := detectAlpineEcosystem(p); got != "Alpine:Edge" {
			t.Fatalf("case %d: detectAlpineEcosystem = %q, want Alpine:Edge", i, got)
		}
	}

	apkDB := strings.Join([]string{
		"P:libssl3",
		"V:3.1.4-r5",
		"o:openssl",
		"",
		"P:openssh-server",
		"V:9.7_p1-r4",
		"o:openssh",
		"",
		"P:busybox",
		"V:1.36.1-r29",
		"",
	}, "\n")
	apkByName := make(map[string]PackageRef)
	apkParseInstalledDB([]byte(apkDB), "Alpine:v3.20", []core.PortExposure{{ProcessName: "sshd", Public: true}}, nil, func(p PackageRef) {
		apkByName[p.Name] = p
	})
	if _, bad := apkByName["libssl3"]; bad {
		t.Fatalf("expected Alpine binary libssl3 mapped to origin openssl")
	}
	if p, ok := apkByName["openssl"]; !ok || p.Version != "3.1.4-r5" {
		t.Fatalf("expected Alpine origin openssl@3.1.4-r5, got %+v", apkByName)
	}
	if p, ok := apkByName["openssh"]; !ok || !p.Exposed || p.Service != "sshd" {
		t.Fatalf("expected Alpine origin openssh exposed via openssh-server/sshd, got %+v", p)
	}
	if p, ok := apkByName["busybox"]; !ok || p.Version != "1.36.1-r29" {
		t.Fatalf("expected fallback to P: busybox when o: absent, got %+v", apkByName)
	}
}

func TestVulnsGoNormalizationELFDedupMultiCVEKEVAndDaemonExposure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Go stdlib GOEXPERIMENT & rc/beta/two-part normalization
	goCases := []struct {
		in   string
		want string
	}{
		{"go1.22.5 X:boringcrypto", "1.22.5"},
		{"go1.23rc1", "1.23.0-rc.1"},
		{"go1.23rc1 X:boringcrypto,loopvar", "1.23.0-rc.1"},
		{"go1.23beta2", "1.23.0-beta.2"},
		{"go1.23", "1.23.0"},
		{"go1.22.3", "1.22.3"},
	}
	for _, tc := range goCases {
		refs := extractGoModuleRefs(&debug.BuildInfo{GoVersion: tc.in}, 1.0)
		if len(refs) != 1 || refs[0].Name != "stdlib" || refs[0].Version != tc.want {
			t.Errorf("extractGoModuleRefs(%q) = %+v, want stdlib@%s", tc.in, refs, tc.want)
		}
	}

	// 2. Go ELF inspection dedup by (PID, exe) + mergeServiceNames + exe owner resolution once per unique exe
	procRoot := t.TempDir()
	binDir := t.TempDir()
	binCaddy := filepath.Join(binDir, "caddy")
	binCustom := filepath.Join(binDir, "customd")
	_ = os.WriteFile(binCaddy, []byte("stub"), 0o755)
	_ = os.WriteFile(binCustom, []byte("stub"), 0o755)
	for _, pid := range []int{101, 102, 103} {
		pdir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
		_ = os.MkdirAll(pdir, 0o755)
		target := binCaddy
		if pid == 103 {
			target = binCustom
		}
		_ = os.Symlink(target, filepath.Join(pdir, "exe"))
	}

	var goInspectCalls atomic.Int32
	var ownerCalls atomic.Int32
	vc := NewVulnsCollector("node-go", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	vc.SetProcRoot(procRoot)
	vc.SetAPKInstalledPath(filepath.Join(t.TempDir(), "no-apk-db"))
	vc.SetPortsProvider(func() []core.PortExposure {
		return []core.PortExposure{
			// PID 101 listens on 3 sockets -> Go ELF MUST be inspected only ONCE!
			{PID: 101, ProcessName: "caddy-http", Port: 80, Public: true},
			{PID: 101, ProcessName: "caddy-https", Port: 443, Public: true},
			{PID: 101, ProcessName: "caddy-admin", Port: 2019, Public: false},
			// PID 102 is a second PID running same exe, sharing a Go module -> service names merged!
			{PID: 102, ProcessName: "edge-proxy", Port: 8443, Public: true},
			// PID 103 listens on 2 ports pointing to binCustom -> exe owner resolved only ONCE!
			{PID: 103, ProcessName: "customd", Port: 9000, Public: true},
			{PID: 103, ProcessName: "customd", Port: 9001, Public: true},
		}
	})
	vc.SetGoInspectFunc(func(binPath string) ([]PackageRef, error) {
		goInspectCalls.Add(1)
		if strings.Contains(binPath, "/103/") {
			return nil, fmt.Errorf("not a go binary")
		}
		return []PackageRef{
			{Name: "golang.org/x/net", Version: "v0.19.0", Ecosystem: "Go"},
		}, nil
	})
	vc.SetExeOwnerResolver(func(ctx context.Context, exePath string) []string {
		ownerCalls.Add(1)
		if exePath == binCustom {
			return []string{"custom-server-pkg"}
		}
		return nil
	})

	// Test pkgCollectExposedOwners directly for deduplication per unique exe path.
	owners := pkgCollectExposedOwners(ctx, procRoot, vc.portsFn(), func(ctx context.Context, exePath string) []string {
		ownerCalls.Add(1)
		if exePath == binCustom {
			return []string{"custom-server-pkg"}
		}
		return nil
	})
	if ownerCalls.Load() != 2 { // 1 for binCaddy, 1 for binCustom (NOT 5!)
		t.Fatalf("expected exe owner resolved once per unique exe (2 calls), got %d", ownerCalls.Load())
	}
	if svc, ok := pkgLookupOwnerExposure(owners, "custom-server-pkg"); !ok || svc != "customd" {
		t.Fatalf("expected custom-server-pkg resolved as exposed via customd, got ok=%v svc=%q", ok, svc)
	}

	// Test CollectInventory Go (PID, exe) dedup & mergeServiceNames (3 unique PIDs: 101, 102, 103).
	inv := vc.CollectInventory(ctx)
	if goInspectCalls.Load() != 3 {
		t.Fatalf("expected Go ELF inspected once per unique (PID, exe) (3 calls), got %d", goInspectCalls.Load())
	}
	var foundMod *PackageRef
	for i := range inv {
		if inv[i].Name == "golang.org/x/net" {
			foundMod = &inv[i]
			break
		}
	}
	if foundMod == nil || !foundMod.Exposed {
		t.Fatalf("expected golang.org/x/net exposed in inventory, got %+v", foundMod)
	}
	for _, wantSvc := range []string{"caddy-http", "caddy-https", "caddy-admin", "edge-proxy"} {
		if !strings.Contains(foundMod.Service, wantSvc) {
			t.Errorf("expected merged service names to contain %q, got %q", wantSvc, foundMod.Service)
		}
	}

	// 3. Multi-CVE alias selection: preserve existing CVE-* ID & prefer KEV CVE alias!
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []any{
				// Existing CVE-* preserved when non-KEV alias exists.
				map[string]any{"vulns": []any{map[string]any{"id": "CVE-2025-1111", "aliases": []string{"CVE-2025-2222"}, "summary": "preserve"}}},
				// Multi-CVE GHSA where FIRST alias is KEV and SECOND is non-KEV -> must pick KEV CVE-2025-3333!
				map[string]any{"vulns": []any{map[string]any{"id": "GHSA-aaaa-bbbb-1111", "aliases": []string{"CVE-2025-3333", "CVE-2025-4444"}, "summary": "kev-first"}}},
				// Existing non-KEV CVE-* with a KEV alias -> must prefer KEV alias CVE-2025-3333!
				map[string]any{"vulns": []any{map[string]any{"id": "CVE-2025-5555", "aliases": []string{"CVE-2025-3333", "CVE-2025-6666"}, "summary": "prefer-kev"}}},
			},
		})
	}))
	defer osvSrv.Close()
	vcAlias := NewVulnsCollector("n-alias", time.Hour, filepath.Join(t.TempDir(), "c.json"))
	vcAlias.SetEndpoints(osvSrv.URL+"/v1/querybatch", "")
	testAllowLoopbackVulnsClient(vcAlias)
	aliasFindings, err := vcAlias.QueryOSVBatch(ctx, []PackageRef{
		{Name: "p1", Version: "1.0", Ecosystem: "Go"},
		{Name: "p2", Version: "1.0", Ecosystem: "Go"},
		{Name: "p3", Version: "1.0", Ecosystem: "Go"},
	}, map[string]struct{}{"CVE-2025-3333": {}})
	if err != nil || len(aliasFindings) != 3 {
		t.Fatalf("QueryOSVBatch alias test failed: err=%v findings=%+v", err, aliasFindings)
	}
	if aliasFindings[0].CVE != "CVE-2025-1111" || aliasFindings[0].KEV {
		t.Fatalf("expected existing CVE-2025-1111 preserved (not overwritten by alias), got %+v", aliasFindings[0])
	}
	if aliasFindings[1].CVE != "CVE-2025-3333" || !aliasFindings[1].KEV {
		t.Fatalf("expected KEV alias CVE-2025-3333 preferred over trailing non-KEV alias, got %+v", aliasFindings[1])
	}
	if aliasFindings[2].CVE != "CVE-2025-3333" || !aliasFindings[2].KEV {
		t.Fatalf("expected KEV alias CVE-2025-3333 preferred over non-KEV base CVE, got %+v", aliasFindings[2])
	}

	// 4. Daemon alias exposure matching + separator boundary anti-false-positive checks!
	daemonPos := []struct {
		proc string
		pkg  string
	}{
		{"docker-proxy", "docker-ce"},
		{"docker-proxy", "docker.io"},
		{"named", "bind9"},
		{"master", "postfix"},
		{"mysqld", "mysql-8.0"},
		{"mariadbd", "mariadb"},
		{"java", "openjdk-17"},
		{"java", "java-17-openjdk"},
		{"beam.smp", "rabbitmq-server"},
		{"beam.smp", "erlang"},
		{"slapd", "openldap"},
		{"smbd", "samba"},
		{"varnishd", "varnish"},
		{"python3", "python3.12"},
		{"node", "nodejs"},
	}
	for _, tc := range daemonPos {
		if _, ok := correlatePackageExposure(tc.pkg, []core.PortExposure{{ProcessName: tc.proc, Public: true}}); !ok {
			t.Errorf("expected daemon proc %q to match package %q", tc.proc, tc.pkg)
		}
	}

	daemonNeg := []struct {
		proc string
		pkg  string
	}{
		{"python3", "python3-apt"},
		{"python3", "python3-certbot"},
		{"python", "python-babel"},
		{"node", "node-lodash"},
		{"node", "nodemon"},
		{"java", "javascript-common"},
		{"salt-master", "postfix"},
		{"renamed", "bind9"},
		{"master", "master-pdf-editor"},
		{"named", "named-pipes"},
	}
	for _, tc := range daemonNeg {
		if svc, ok := correlatePackageExposure(tc.pkg, []core.PortExposure{{ProcessName: tc.proc, Public: true}}); ok {
			t.Errorf("expected proc %q NOT to match unrelated package %q (matched svc=%q)", tc.proc, tc.pkg, svc)
		}
	}

	// Shared library anti-false-positive checks: libc.so -> NOT libc-ares*; libssh2.so -> NOT openssh!
	libcExposed := make(map[string]string)
	for _, p := range mapSharedLibToPackages("libc.so.6") {
		libcExposed[p] = "nginx"
	}
	if _, ok := matchExposedLibrary("glibc", libcExposed); !ok {
		t.Errorf("expected libc.so.6 to expose glibc")
	}
	if _, ok := matchExposedLibrary("libc-ares2", libcExposed); ok {
		t.Errorf("expected libc.so.6 NOT to expose unrelated libc-ares2")
	}
	if _, ok := matchExposedLibrary("libc-ares2", map[string]string{"libc": "nginx"}); ok {
		t.Errorf("expected bare libc key NOT to expose unrelated libc-ares2")
	}
	ssh2Exposed := make(map[string]string)
	for _, p := range mapSharedLibToPackages("libssh2.so.1.0.1") {
		ssh2Exposed[p] = "curl-svc"
	}
	if _, ok := matchExposedLibrary("libssh2", ssh2Exposed); !ok {
		t.Errorf("expected libssh2.so to expose libssh2")
	}
	if _, ok := matchExposedLibrary("openssh", ssh2Exposed); ok {
		t.Errorf("expected libssh2.so NOT to expose unrelated openssh")
	}
	if _, ok := matchExposedLibrary("libssh", ssh2Exposed); ok {
		t.Errorf("expected libssh2.so NOT to expose unrelated libssh")
	}
}

func TestVulnsDetailCacheLRUEvictionAndOwnerParsers(t *testing.T) {
	vc := NewVulnsCollector("node-lru", time.Hour, filepath.Join(t.TempDir(), "vulns-cache.json"))
	vc.mu.Lock()
	for i := 0; i < maxVulnCacheEntries+25; i++ {
		id := fmt.Sprintf("OSV-%05d", i)
		vc.vulnCache[id] = osvVuln{ID: id, Summary: "s"}
		vc.vulnTouchLocked(id)
	}
	// Touch OSV-00000 so it becomes the most recently used and survives eviction!
	vc.vulnTouchLocked("OSV-00000")
	vc.vulnEvictLocked("")
	gotLen := len(vc.vulnCache)
	_, hasTouchedOldest := vc.vulnCache["OSV-00000"]
	_, hasEvicted := vc.vulnCache["OSV-00001"]
	_, hasNewest := vc.vulnCache[fmt.Sprintf("OSV-%05d", maxVulnCacheEntries+24)]
	vc.mu.Unlock()

	if gotLen != maxVulnCacheEntries {
		t.Fatalf("expected cache bounded at %d, got %d", maxVulnCacheEntries, gotLen)
	}
	if !hasTouchedOldest {
		t.Fatalf("expected recently touched OSV-00000 retained by LRU")
	}
	if hasEvicted {
		t.Fatalf("expected oldest untouched OSV-00001 evicted by LRU")
	}
	if !hasNewest {
		t.Fatalf("expected newest entry retained by LRU")
	}

	// Owner parser verification for dpkg -S, rpm -qf, apk info --who-owns.
	dpkgOwners := pkgParseDPKGOwnerOutput([]byte("diversion by foo from: /usr/sbin/sshd\nopenssh-server:amd64, openssh-sftp-server: /usr/sbin/sshd\n"))
	if len(dpkgOwners) != 2 || dpkgOwners[0] != "openssh-server" || dpkgOwners[1] != "openssh-sftp-server" {
		t.Fatalf("unexpected pkgParseDPKGOwnerOutput: %+v", dpkgOwners)
	}
	rpmOwners := pkgParseRPMOwnerOutput([]byte("bind-chroot\tbind-9.16.23-18.el9.src.rpm\n"))
	if len(rpmOwners) != 2 || rpmOwners[0] != "bind-chroot" || rpmOwners[1] != "bind" {
		t.Fatalf("unexpected pkgParseRPMOwnerOutput: %+v", rpmOwners)
	}
	apkOwners := pkgParseAPKOwnerOutput([]byte("/usr/sbin/nginx is owned by nginx-1.24.0-r15\n"))
	if len(apkOwners) != 1 || apkOwners[0] != "nginx" {
		t.Fatalf("unexpected pkgParseAPKOwnerOutput: %+v", apkOwners)
	}
}

func TestCompactOSVVulnStripsBloatAndSaveDetailCacheEnforces4MiBCap(t *testing.T) {
	// 1. Giant Go advisory with 5,000 versions, 500 symbols per import, GIT commit range,
	// unfixed range, duplicate affected entry, zero-range/zero-binary entry, and unrelated database_specific.
	versions := make([]string, 5000)
	for i := range versions {
		versions[i] = fmt.Sprintf("1.22.%d-rc.%d", i/10, i%10)
	}
	symbols := make([]string, 500)
	for i := range symbols {
		symbols[i] = fmt.Sprintf("VeryLongExportedSymbolNameNumber%04d", i)
	}
	imports := make([]map[string]any, 8)
	for i := range imports {
		imports[i] = map[string]any{
			"path":    fmt.Sprintf("crypto/internal/pkg%d", i),
			"symbols": symbols,
			"goos":    []string{"linux", "darwin"},
			"goarch":  []string{"amd64", "arm64"},
		}
	}
	goAff := map[string]any{
		"package":  map[string]string{"name": "stdlib", "ecosystem": "Go"},
		"versions": versions,
		"ranges": []any{
			map[string]any{
				"type": "GIT",
				"events": []any{
					map[string]string{"introduced": "0123456789abcdef0123456789abcdef01234567"},
					map[string]string{"fixed": "fedcba9876543210fedcba9876543210fedcba98"},
				},
			},
			map[string]any{
				"type": "SEMVER",
				"events": []any{
					map[string]string{"introduced": "0"},
					map[string]string{"fixed": "1.22.5"},
				},
			},
			map[string]any{
				"type": "SEMVER",
				"events": []any{
					map[string]string{"introduced": "1.23.0"},
				},
			},
		},
		"ecosystem_specific": map[string]any{
			"imports": imports,
		},
		"database_specific": map[string]any{
			"source":      "https://vuln.go.dev/ID/GO-2026-4242.json",
			"extra_bloat": strings.Repeat("Z", 4096),
		},
	}
	emptyAff := map[string]any{
		"package":           map[string]string{"name": "stdlib", "ecosystem": "Go"},
		"versions":          versions[:100],
		"database_specific": map[string]any{"extra_bloat": strings.Repeat("Y", 2048)},
	}
	rawPayload, err := json.Marshal(map[string]any{
		"id":       "GO-2026-4242",
		"modified": "2026-12-24T00:00:00Z",
		"aliases":  []string{"CVE-2026-4242", "CVE-2026-4242"},
		"summary":  "Short summary",
		"details":  strings.Repeat("Long advisory prose block. ", 1000),
		"severity": []any{
			map[string]string{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
		"database_specific": map[string]any{
			"url":        "https://pkg.go.dev/vuln/GO-2026-4242",
			"cwe_ids":    []string{"CWE-787", "CWE-125"},
			"huge_field": strings.Repeat("X", 8192),
		},
		"affected": []any{goAff, goAff, emptyAff},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rawPayload) < 100*1024 {
		t.Fatalf("expected synthetic raw OSV JSON > 100 KB, got %d bytes", len(rawPayload))
	}

	var parsed osvVuln
	if err := json.Unmarshal(rawPayload, &parsed); err != nil {
		t.Fatal(err)
	}
	compact := compactOSVVuln(parsed)
	compactBytes, err := json.Marshal(compact)
	if err != nil {
		t.Fatal(err)
	}
	if len(compactBytes) >= 1024 {
		t.Fatalf("expected compacted Go advisory < 1 KB, got %d bytes: %s", len(compactBytes), string(compactBytes))
	}
	compactStr := string(compactBytes)
	for _, forbidden := range []string{"versions", "symbols", "VeryLongExportedSymbol", "GIT", "0123456789abcdef", "extra_bloat", "huge_field", "crypto/internal"} {
		if strings.Contains(compactStr, forbidden) {
			t.Fatalf("expected compacted JSON to strip %q, got: %s", forbidden, compactStr)
		}
	}
	if len(compact.Affected) != 1 {
		t.Fatalf("expected duplicate and empty affected entries collapsed to 1, got %d: %+v", len(compact.Affected), compact.Affected)
	}
	if fix := firstFixedInAffected(compact.Affected[0], "1.22.3"); fix != "1.22.5" {
		t.Fatalf("firstFixedInAffected(1.22.3) = %q, want 1.22.5", fix)
	}
	if fix := firstFixedInAffected(compact.Affected[0], "1.22.5"); fix != "" {
		t.Fatalf("firstFixedInAffected(1.22.5) = %q, want empty", fix)
	}
	if cve, isKEV := vulnSelectCanonicalCVE(compact, map[string]struct{}{"CVE-2026-4242": {}}); cve != "CVE-2026-4242" || !isKEV {
		t.Fatalf("vulnSelectCanonicalCVE = (%q, %v), want (CVE-2026-4242, true)", cve, isKEV)
	}
	if cvss := parseOSVCVSS(compact, false); cvss != 9.8 {
		t.Fatalf("parseOSVCVSS = %.1f, want 9.8", cvss)
	}
	if isNonLinuxOnlyGoAdvisory(compact, PackageRef{Name: "stdlib", Ecosystem: "Go"}) {
		t.Fatalf("expected linux+darwin Go advisory NOT to be filtered out on Linux")
	}
	if len(compact.Affected[0].EcosystemSpecific.Imports) != 1 ||
		strings.Join(compact.Affected[0].EcosystemSpecific.Imports[0].GOARCH, ",") != "amd64,arm64" {
		t.Fatalf("expected compact GOOS/GOARCH preserved, got %+v", compact.Affected[0].EcosystemSpecific.Imports)
	}

	// Windows-only Go advisory with giant symbols MUST still be filtered out on Linux after compaction!
	winRaw, _ := json.Marshal(map[string]any{
		"id":      "GO-2026-4243",
		"aliases": []string{"CVE-2026-4243"},
		"summary": "Windows-specific syscall bug",
		"affected": []any{
			map[string]any{
				"package":  map[string]string{"name": "stdlib", "ecosystem": "Go"},
				"versions": versions[:500],
				"ecosystem_specific": map[string]any{
					"imports": []any{
						map[string]any{"path": "syscall", "symbols": symbols, "goos": []string{"windows"}},
					},
				},
			},
		},
	})
	var winParsed osvVuln
	if err := json.Unmarshal(winRaw, &winParsed); err != nil {
		t.Fatal(err)
	}
	winCompact := compactOSVVuln(winParsed)
	winBytes, _ := json.Marshal(winCompact)
	if len(winBytes) >= 1024 {
		t.Fatalf("expected compacted Windows-only Go advisory < 1 KB, got %d bytes", len(winBytes))
	}
	if !isNonLinuxOnlyGoAdvisory(winCompact, PackageRef{Name: "stdlib", Ecosystem: "Go"}) {
		t.Fatalf("expected Windows-only Go advisory filtered out after compaction: %+v", winCompact)
	}

	// 2. Multi-distro Ubuntu USN: 60 affected entries + 50 binaries each + empty-range entries ->
	// capped at 32 globally, filtered strictly to host ecosystems with compactOSVVulnForHost,
	// qualitative severity hoisted, and binary patch matching preserved.
	ecos := []string{"Ubuntu:16.04:LTS", "Ubuntu:18.04:LTS", "Ubuntu:20.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Debian:12"}
	bigBins := make([]map[string]string, 50)
	for i := range bigBins {
		bigBins[i] = map[string]string{
			"binary_name":    fmt.Sprintf("linux-modules-extra-5.15.0-%03d-generic", i),
			"binary_version": "5.15.0-120.130",
		}
	}
	bigBins[0]["binary_name"] = "php8.1-fpm"
	var usnAffected []any
	for i := 0; i < 60; i++ {
		eco := ecos[i%len(ecos)]
		pkgName := fmt.Sprintf("linux-flavor-%02d", i)
		if i == 3 {
			pkgName = "php8.1"
		}
		usnAffected = append(usnAffected, map[string]any{
			"package": map[string]string{"name": pkgName, "ecosystem": eco},
			"ranges": []any{
				map[string]any{
					"type": "ECOSYSTEM",
					"events": []any{
						map[string]string{"introduced": "0"},
						map[string]string{"fixed": fmt.Sprintf("5.15.0-%d.1", 100+i)},
					},
				},
			},
			"ecosystem_specific": map[string]any{
				"ubuntu_priority": "high",
				"binaries":        bigBins,
			},
		})
	}
	// Add 40 unfixed zero-fix entries (ubuntu_priority only) that must be dropped after hoisting.
	for i := 0; i < 40; i++ {
		usnAffected = append(usnAffected, map[string]any{
			"package": map[string]string{"name": fmt.Sprintf("unfixed-%02d", i), "ecosystem": "Ubuntu:22.04:LTS"},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}}}},
			"ecosystem_specific": map[string]any{
				"ubuntu_priority": "high",
			},
		})
	}
	usnRaw, _ := json.Marshal(map[string]any{
		"id":       "USN-9999-1",
		"aliases":  []string{"CVE-2026-9999"},
		"summary":  "Ubuntu multi-distro kernel USN",
		"affected": usnAffected,
	})
	var usnParsed osvVuln
	if err := json.Unmarshal(usnRaw, &usnParsed); err != nil {
		t.Fatal(err)
	}
	usnGlobal := compactOSVVuln(usnParsed)
	if len(usnGlobal.Affected) > maxOSVAffectedPerVuln {
		t.Fatalf("expected global compacted affected <= %d, got %d", maxOSVAffectedPerVuln, len(usnGlobal.Affected))
	}
	for _, aff := range usnGlobal.Affected {
		if len(aff.EcosystemSpecific.Binaries) > maxOSVBinariesPerAff {
			t.Fatalf("expected binaries per affected <= %d, got %d", maxOSVBinariesPerAff, len(aff.EcosystemSpecific.Binaries))
		}
	}
	if got := parseOSVCVSS(usnGlobal, false); got != 7.5 {
		t.Fatalf("expected hoisted qualitative severity 7.5, got %.1f", got)
	}

	usnHost := compactOSVVulnForHost(usnParsed, []string{"Ubuntu:22.04:LTS", "Go"})
	if len(usnHost.Affected) != 10 {
		t.Fatalf("expected strictly 10 Ubuntu:22.04:LTS fixed affected entries (out of 100), got %d", len(usnHost.Affected))
	}
	for _, aff := range usnHost.Affected {
		if aff.Package.Ecosystem != "Ubuntu:22.04:LTS" {
			t.Fatalf("expected non-host ecosystem stripped, got %q", aff.Package.Ecosystem)
		}
	}
	if fix := extractOSVPatchVersion(usnHost, PackageRef{Name: "php8.1-fpm", Version: "5.15.0-100.1", Ecosystem: "Ubuntu:22.04:LTS"}); fix != "5.15.0-103.1" {
		t.Fatalf("expected binary fallback patch 5.15.0-103.1 on Ubuntu:22.04:LTS, got %q", fix)
	}

	// 3. saveOSVDetailCache MUST enforce the hard 4 MiB serialized JSON cap via LRU eviction!
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "vulns-cache.json")
	vc := NewVulnsCollector("node-cap", time.Hour, cachePath)

	// Build ~2,400 realistic compact-ish entries (~2.5 KB JSON each -> ~6 MiB > 4 MiB).
	makeBigEntry := func(id string) osvVuln {
		v := osvVuln{
			ID:       id,
			Modified: "2026-12-24T00:00:00Z",
			Aliases:  []string{"CVE-2026-" + id[len(id)-5:]},
			Summary:  strings.Repeat("A", vulnMaxSummaryBytes),
		}
		for j := 0; j < 14; j++ {
			var aff osvAffected
			aff.Package.Name = fmt.Sprintf("pkg-long-name-%02d-%s", j, id)
			aff.Package.Ecosystem = "Ubuntu:22.04:LTS"
			aff.Ranges = []struct {
				Type   string `json:"type"`
				Events []struct {
					Introduced   string `json:"introduced,omitempty"`
					Fixed        string `json:"fixed,omitempty"`
					LastAffected string `json:"last_affected,omitempty"`
				} `json:"events"`
			}{
				{
					Type: "ECOSYSTEM",
					Events: []struct {
						Introduced   string `json:"introduced,omitempty"`
						Fixed        string `json:"fixed,omitempty"`
						LastAffected string `json:"last_affected,omitempty"`
					}{
						{Introduced: "0"},
						{Fixed: fmt.Sprintf("1.2.%d-0ubuntu2.22.04.1", j)},
					},
				},
			}
			v.Affected = append(v.Affected, aff)
		}
		return v
	}

	const totalEntries = 2400
	vc.mu.Lock()
	for i := 0; i < totalEntries; i++ {
		id := fmt.Sprintf("OSV-%05d", i)
		vc.vulnCache[id] = makeBigEntry(id)
		vc.vulnTouchLocked(id)
	}
	// Re-touch OSV-00000 so it becomes MRU and MUST survive 4 MiB LRU eviction!
	vc.vulnTouchLocked("OSV-00000")
	vc.mu.Unlock()

	vc.saveOSVDetailCache()

	detailPath := filepath.Join(dir, vulnDetailCacheFilename)
	fi, err := os.Stat(detailPath)
	if err != nil {
		t.Fatalf("expected osv-detail-cache.json written: %v", err)
	}
	if fi.Size() > maxOSVDetailCacheBytes {
		t.Fatalf("osv-detail-cache.json exceeded 4 MiB hard cap: got %d bytes (> %d)", fi.Size(), maxOSVDetailCacheBytes)
	}
	if fi.Size() < 3<<20 {
		t.Fatalf("saveOSVDetailCache over-evicted too aggressively: got %d bytes (expected close to 4 MiB)", fi.Size())
	}

	rawSaved, err := os.ReadFile(detailPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved osvDetailCacheFile
	if err := json.Unmarshal(rawSaved, &saved); err != nil {
		t.Fatalf("saved osv-detail-cache.json invalid JSON: %v", err)
	}
	if saved.Version != osvDetailCacheVersion {
		t.Fatalf("saved cache version = %d, want %d", saved.Version, osvDetailCacheVersion)
	}
	diskIDs := make(map[string]struct{}, len(saved.Entries))
	for _, e := range saved.Entries {
		diskIDs[e.Vuln.ID] = struct{}{}
	}
	if _, ok := diskIDs["OSV-00000"]; !ok {
		t.Fatalf("expected MRU re-touched OSV-00000 retained on disk")
	}
	if _, ok := diskIDs[fmt.Sprintf("OSV-%05d", totalEntries-1)]; !ok {
		t.Fatalf("expected newest entry OSV-%05d retained on disk", totalEntries-1)
	}
	if _, ok := diskIDs["OSV-00001"]; ok {
		t.Fatalf("expected oldest untouched OSV-00001 evicted from disk by 4 MiB LRU cap")
	}
	vc.mu.RLock()
	_, memHasEvicted := vc.vulnCache["OSV-00001"]
	_, memHasMRU := vc.vulnCache["OSV-00000"]
	vc.mu.RUnlock()
	if memHasEvicted || !memHasMRU {
		t.Fatalf("expected in-memory cache synced with 4 MiB disk eviction: memHasEvicted=%v memHasMRU=%v", memHasEvicted, memHasMRU)
	}

	// 4. Upgrading from a bloated legacy Version:1 >4 MiB cache on disk MUST automatically
	// compact & rewrite to Version:2 <= 4 MiB on load!
	legacyDir := t.TempDir()
	legacyCachePath := filepath.Join(legacyDir, "vulns-cache.json")
	legacyDetailPath := filepath.Join(legacyDir, vulnDetailCacheFilename)
	legacyEntries := make([]osvDetailCacheEntry, 0, totalEntries)
	for i := 0; i < totalEntries; i++ {
		id := fmt.Sprintf("LEG-%05d", i)
		legacyEntries = append(legacyEntries, osvDetailCacheEntry{
			Vuln:     makeBigEntry(id),
			LastUsed: int64(i + 1),
		})
	}
	legacyBytes, err := json.Marshal(osvDetailCacheFile{Version: 1, Entries: legacyEntries})
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyBytes) <= maxOSVDetailCacheBytes {
		t.Fatalf("expected synthetic legacy cache > 4 MiB, got %d bytes", len(legacyBytes))
	}
	if err := os.WriteFile(legacyDetailPath, legacyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	vcLegacy := NewVulnsCollector("node-legacy", time.Hour, legacyCachePath)
	vcLegacy.ensureOSVDetailCacheLoaded([]string{"Ubuntu:22.04:LTS", "Go"})
	reFi, err := os.Stat(legacyDetailPath)
	if err != nil {
		t.Fatal(err)
	}
	if reFi.Size() > maxOSVDetailCacheBytes {
		t.Fatalf("expected oversized legacy v1 cache automatically shrunk <= 4 MiB on load, got %d bytes", reFi.Size())
	}
}
