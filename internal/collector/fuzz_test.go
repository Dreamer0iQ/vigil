package collector

import (
	"math"
	"testing"
	"time"
)

func FuzzParseAuthLogLine(f *testing.F) {
	seeds := []string{
		"Dec 20 18:00:01 vps sshd[1234]: Failed password for invalid user admin from 198.51.100.7 port 44444 ssh2",
		"Dec 20 18:00:02 vps sshd[1235]: Failed password for root from 2001:db8::42 port 55555 ssh2",
		"Dec 20 18:00:03 vps sshd[1236]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.99 user=root",
		"2026-12-20T18:00:04+0000 vps sshd[1237]: Invalid user oracle from 192.0.2.15 port 33221",
		"Dec 20 18:00:05 vps sshd[1238]: Accepted publickey for ops from 198.51.100.1 port 51234 ssh2: ED25519 SHA256:abc123",
		"",
		"   ",
		"Failed password from not-an-ip port 22",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	now := time.Date(2026, 12, 20, 18, 30, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, line string) {
		_, _ = parseJournaldTimestamp(line)

		c := NewDDOSLogsCollector("fuzz-node", time.Minute, nil, nil, nil)
		c.sshFailThreshold = 1
		sigs, _ := c.AnalyzeSSHLogLines([]string{line}, now)
		for _, sig := range sigs {
			ip, _ := sig.RawData["ip"].(string)
			if ip == "" {
				t.Fatalf("emitted ssh_brute signal with empty IP for line %q", line)
			}
		}
	})
}

func FuzzParseNginxAccessLogLine(f *testing.F) {
	seeds := []string{
		`198.51.100.10 - - [20/Dec/2026:18:00:01 +0000] "GET /api/users/42 HTTP/1.1" 200 1024 "-" "Mozilla/5.0"`,
		`2001:db8::1 - - [20/Dec/2026:18:00:02 +0000] "GET /../../etc/passwd HTTP/2.0" 403 189 "-" "curl/8.0"`,
		`203.0.113.5 - - [20/Dec/2026:18:00:03 +0000] "POST /login HTTP/1.1" 401 512 "-" "python-requests"`,
		`{"request":{"client_ip":"198.51.100.22","uri":"/api/v1/items?id=99"},"status":200,"size":4096}`,
		`{"request":{"remote_ip":"2001:db8::9","uri":"/%2e%2e/etc/passwd"},"status":404,"size":0}`,
		`{invalid json`,
		"",
		`127.0.0.1 - - [bad] "GET / HTTP/1.1" 200 0`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, line string) {
		ip, uri, _, _, ok := parseAccessLogLine(line)
		if ok {
			if ip == "" || uri == "" {
				t.Fatalf("parseAccessLogLine(%q) returned ok=true with empty ip=%q or uri=%q", line, ip, uri)
			}
		}
	})
}

func FuzzCompareVersion(f *testing.F) {
	seeds := [][2]string{
		{"1.2.3", "1.2.4"},
		{"v1.24.0", "1.24.0"},
		{"go1.23.1", "go1.23.2"},
		{"1.2.3-rc.1", "1.2.3"},
		{"1.2.3-alpha+build1", "1.2.3-beta+build2"},
		{"2.0", "2.0.0"},
		{"0.0.0", "0.0.1"},
		{"1:3.0.11-1~deb12u2", "1:3.0.13-1~deb12u1"},
		{"", "1.0.0"},
		{"not-a-version", "1.2.3"},
	}
	for _, pair := range seeds {
		f.Add(pair[0], pair[1])
	}

	f.Fuzz(func(t *testing.T, a, b string) {
		cmpAB, okAB := compareSemver(a, b)
		cmpBA, okBA := compareSemver(b, a)
		if okAB != okBA {
			t.Fatalf("compareSemver ok mismatch: (%q,%q)=%v vs (%q,%q)=%v", a, b, okAB, b, a, okBA)
		}
		if okAB {
			if cmpAB != -cmpBA {
				t.Fatalf("compareSemver antisymmetry violated: cmp(%q,%q)=%d vs cmp(%q,%q)=%d", a, b, cmpAB, b, a, cmpBA)
			}
			if cmpAA, okAA := compareSemver(a, a); !okAA || cmpAA != 0 {
				t.Fatalf("compareSemver reflexivity violated for %q: cmp=%d ok=%v", a, cmpAA, okAA)
			}
		}
	})
}

func FuzzParseCVSSVector(f *testing.F) {
	seeds := []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:L",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
		"",
		"CVSS:3.1/BAD",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, vec string) {
		for _, score := range []float64{parseCVSS3Vector(vec), parseCVSS4Vector(vec)} {
			if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 10.0 {
				t.Fatalf("CVSS score out of range [0,10]: %v for %q", score, vec)
			}
		}
	})
}

func BenchmarkParseLogLine(b *testing.B) {
	nginxLine := `198.51.100.10 - - [20/Dec/2026:18:00:01 +0000] "GET /api/users/42 HTTP/1.1" 200 1024 "-" "Mozilla/5.0"`
	caddyLine := `{"request":{"client_ip":"198.51.100.22","uri":"/api/v1/items?id=99"},"status":200,"size":4096}`
	sshLine := `Dec 20 18:00:01 vps sshd[1234]: Failed password for invalid user admin from 198.51.100.7 port 44444 ssh2`

	b.Run("nginx_access", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _, _, _, _ = parseAccessLogLine(nginxLine)
		}
	})

	b.Run("caddy_json", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _, _, _, _ = parseAccessLogLine(caddyLine)
		}
	})

	b.Run("ssh_auth", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = reSSHFailed.FindStringSubmatch(sshLine)
		}
	})
}

func BenchmarkCompareVersion(b *testing.B) {
	pairs := [][2]string{
		{"v1.24.0", "v1.24.1"},
		{"go1.23.4", "go1.23.4-rc.1"},
		{"2.10.3", "2.9.9"},
		{"1.0.0+meta", "1.0.0"},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		p := pairs[i%len(pairs)]
		_, _ = compareSemver(p[0], p[1])
	}
}
