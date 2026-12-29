package collector

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestDDOSPathTraversalSlidingWindowPatternsAndCDNHandling(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.TrustedProxies = []string{"192.0.2.50"}
	g := policy.NewGuard(cfg)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })

	dc := NewDDOSLogsCollector("msk-node-1", time.Minute, g, nil, nil)
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// 1. Verify all new traversal patterns are detected, while bare %5c without traversal is NOT.
	for _, uri := range []string{
		`/static/..\windows\win.ini`,
		`/static/..%5cetc/passwd`,
		`/static/.%2e%5cetc/passwd`,
		`/static/%2e.%5cetc/passwd`,
		`/static/%252e%252e/etc/passwd`,
		`/static/.%2e/etc/passwd`,
		`/static/%2e./etc/passwd`,
		`/api/files/..`,
		`/api/files/..?x=1`,
	} {
		if !isPathTraversalURI(uri) {
			t.Errorf("isPathTraversalURI(%q) = false, want true", uri)
		}
	}
	for _, safeURI := range []string{
		`/search?q=DOMAIN%5Cuser`,
		`/api/login?user=CORP%5calice`,
		`/files/foo%5cbar`,
		`/assets/app.v1.2.js`,
	} {
		if isPathTraversalURI(safeURI) {
			t.Errorf("isPathTraversalURI(%q) = true, want false", safeURI)
		}
	}
	if safeSigs := dc.AnalyzeAccessLogLines([]string{
		`198.51.100.39 - - [24/Dec/2026:12:00:00 +0000] "GET /search?q=DOMAIN%5Cuser HTTP/1.1" 200 1024`,
	}, t0); len(safeSigs) != 0 {
		t.Fatalf("expected 0 signals for benign 200 OK URL containing bare %%5C, got %+v", safeSigs)
	}

	// 2. Sliding window across 3 ticks (4 + 4 + 4 = 12 hits within 5m -> escalates info -> warn).
	mkLine := func(ip, uri string, status, bytes int) string {
		return fmt.Sprintf(`%s - - [24/Dec/2026:12:00:00 +0000] "GET %s HTTP/1.1" %d %d`, ip, uri, status, bytes)
	}
	batch := []string{
		mkLine("198.51.100.30", "/static/%252e%252e/etc/passwd", 404, 120),
		mkLine("198.51.100.30", "/static/.%2e/etc/passwd", 404, 120),
		mkLine("198.51.100.30", "/static/%2e./etc/passwd", 404, 120),
		mkLine("198.51.100.30", "/api/files/..", 404, 120),
	}
	s1 := dc.AnalyzeAccessLogLines(batch, t0)
	if len(s1) != 1 || s1[0].Severity != core.SeverityInfo || s1[0].ForceImmediate {
		t.Fatalf("tick 1 (4 hits): want info/!ForceImmediate, got %+v", s1)
	}
	_ = dc.AnalyzeAccessLogLines(batch, t0.Add(1*time.Minute))
	s3 := dc.AnalyzeAccessLogLines(batch, t0.Add(2*time.Minute))
	if len(s3) != 1 || s3[0].Severity != core.SeverityWarn {
		t.Fatalf("tick 3 (12 hits in 5m window): want warn, got %+v", s3)
	}

	// 3. 204 and 200 with 0 bytes must NOT count as successHits; non-zero 200 sets ForceImmediate=true!
	sZero := dc.AnalyzeAccessLogLines([]string{
		mkLine("198.51.100.31", "/static/../etc/passwd", 204, 0),
		mkLine("198.51.100.31", "/static/../etc/passwd", 200, 0),
	}, t0)
	if len(sZero) != 1 || sZero[0].Severity != core.SeverityInfo || sZero[0].ForceImmediate {
		t.Fatalf("expected 204 and 0-byte 200 NOT to trigger successHits, got %+v", sZero)
	}
	sHit := dc.AnalyzeAccessLogLines([]string{
		mkLine("198.51.100.31", "/static/../etc/passwd", 200, 512),
	}, t0.Add(10*time.Second))
	if len(sHit) != 1 || sHit[0].Severity != core.SeverityHigh || !sHit[0].ForceImmediate {
		t.Fatalf("expected non-zero 200 traversal to trigger High + ForceImmediate, got %+v", sHit)
	}

	// 4. Cloudflare edge IP without real-IP header must NOT emit attack signal blaming Cloudflare;
	// instead emits a single SeverityWarn cdn_realip_misconfig alert.
	var cfLines []string
	for i := 0; i < 35; i++ {
		cfLines = append(cfLines, mkLine("104.23.229.56", "/admin", 403, 128))
	}
	cfLines = append(cfLines, mkLine("104.23.229.56", "/../etc/passwd", 404, 128))
	cfSigs := dc.AnalyzeAccessLogLines(cfLines, t0)
	if len(cfSigs) != 1 || cfSigs[0].Fingerprint != "cdn_realip_misconfig:msk-node-1" || cfSigs[0].Severity != core.SeverityWarn {
		t.Fatalf("expected only SeverityWarn cdn_realip_misconfig for Cloudflare IP, got %+v", cfSigs)
	}

	// 5. Caddy JSON with Cloudflare client_ip + CF-Connecting-IP attributes to the real attacker IP.
	caddyLine := `{"request":{"client_ip":"104.23.229.56","uri":"/static/../etc/passwd","headers":{"Cf-Connecting-Ip":["203.0.113.88"]}},"status":200,"size":1024}`
	caddySigs := dc.AnalyzeAccessLogLines([]string{caddyLine}, t0)
	if len(caddySigs) != 1 || caddySigs[0].Fingerprint != "path_traversal:msk-node-1:203.0.113.88" || !caddySigs[0].ForceImmediate {
		t.Fatalf("expected real client IP 203.0.113.88 extracted from Caddy CF-Connecting-IP header, got %+v", caddySigs)
	}
}

func TestV042High2SSHFailedStrictRegexAntiSpoofAndStaleAuthFallback(t *testing.T) {
	t.Run("extractSSHFailedIP_adversarial_anti_spoof", func(t *testing.T) {
		cases := []struct {
			name   string
			line   string
			wantIP string
			wantOK bool
		}{
			{
				name:   "pam_unix_user_contains_spoofed_from_and_rhost",
				line:   `Dec 25 10:00:01 vps sshd[1001]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5 user=admin from 8.8.8.8 rhost=1.1.1.1`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "pam_unix_sshd_session_user_contains_spoofed_rhost",
				line:   `2026-12-25T10:00:01+0000 vps sshd-session[1002]: pam_unix(sshd-session:auth): authentication failure; logname= uid=0 rhost=2001:db8::42  user=root rhost=1.1.1.1`,
				wantIP: "2001:db8::42",
				wantOK: true,
			},
			{
				name:   "pam_unix_empty_rhost_must_not_capture_from_user",
				line:   `Dec 25 10:00:01 vps sshd[1003]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=  user=admin rhost=1.1.1.1`,
				wantIP: "",
				wantOK: false,
			},
			{
				name:   "failed_password_quoted_from_in_invalid_user",
				line:   `Dec 25 10:00:02 vps sshd[1004]: Failed password for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_password_full_spoofed_from_port_ssh2_in_user",
				line:   `Dec 25 10:00:03 vps sshd[1005]: Failed password for invalid user foo from 8.8.8.8 port 9999 ssh2 from 203.0.113.5 port 44444 ssh2`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_publickey_spoofed_user_and_key_tail",
				line:   `Dec 25 10:00:04 vps sshd-session[1006]: Failed publickey for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2: ED25519 SHA256:badkey`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_publickey_cert_id_with_from_must_not_hijack",
				line:   `Dec 25 10:00:05 vps sshd[1007]: Failed publickey for root from 203.0.113.5 port 44444 ssh2: RSA-CERT SHA256:abc ID from 8.8.8.8 port 1234`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_keyboard_interactive_pam",
				line:   `Dec 25 10:00:06 vps sshd[1008]: Failed keyboard-interactive/pam for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "invalid_user_with_spoofed_from_and_port",
				line:   `Dec 25 10:00:07 vps sshd[1009]: Invalid user foo from 8.8.8.8 port 1111 from 203.0.113.5 port 44444`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "invalid_user_without_port",
				line:   `Dec 25 10:00:08 vps sshd[1010]: Invalid user bob from 203.0.113.5`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "connection_closed_authenticating_user_preauth",
				line:   `Dec 25 10:00:09 vps sshd[1011]: Connection closed by authenticating user root 203.0.113.5 port 44444 [preauth]`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "connection_closed_invalid_user_spoofed_preauth",
				line:   `Dec 25 10:00:10 vps sshd[1012]: Connection closed by invalid user "8.8.8.8 port 9999 [preauth]" 203.0.113.5 port 44444 [preauth]`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "max_auth_attempts_exceeded_spoofed_user",
				line:   `Dec 25 10:00:11 vps sshd[1013]: error: maximum authentication attempts exceeded for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2 [preauth]`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "trailing_garbage_after_ssh2_rejected_for_password",
				line:   `Dec 25 10:00:12 vps sshd[1014]: Failed password for root from 203.0.113.5 port 44444 ssh2 trailing from 8.8.8.8 port 9999`,
				wantIP: "",
				wantOK: false,
			},
			{
				name:   "unanchored_non_sshd_process_rejected",
				line:   `Dec 25 10:00:13 vps sudo[1015]: Failed password for root from 8.8.8.8 port 44444 ssh2`,
				wantIP: "",
				wantOK: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotIP, gotOK := extractSSHFailedIP(tc.line)
				if gotOK != tc.wantOK || gotIP != tc.wantIP {
					t.Fatalf("extractSSHFailedIP(%q) = (%q, %v), want (%q, %v)", tc.line, gotIP, gotOK, tc.wantIP, tc.wantOK)
				}
			})
		}

		// End-to-end AnalyzeSSHLogLines: 203.0.113.5 reaches threshold; 8.8.8.8 and 1.1.1.1 MUST NEVER be blamed.
		dc := NewDDOSLogsCollector("node-ssh-v042", time.Minute, nil, nil, nil)
		dc.sshFailThreshold = 4
		lines := []string{
			`Dec 25 10:00:01 vps sshd[1001]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5 user=admin from 8.8.8.8 rhost=1.1.1.1`,
			`Dec 25 10:00:02 vps sshd[1002]: Failed password for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2`,
			`Dec 25 10:00:03 vps sshd[1003]: Connection closed by invalid user "from 8.8.8.8" 203.0.113.5 port 44445 [preauth]`,
			`Dec 25 10:00:04 vps sshd[1004]: error: maximum authentication attempts exceeded for invalid user "from 8.8.8.8" from 203.0.113.5 port 44446 ssh2 [preauth]`,
		}
		sigs, _ := dc.AnalyzeSSHLogLines(lines, time.Date(2026, 12, 25, 10, 1, 0, 0, time.UTC))
		if len(sigs) != 1 || sigs[0].Fingerprint != "ssh_brute:node-ssh-v042:203.0.113.5" {
			t.Fatalf("expected single ssh_brute for 203.0.113.5 (never 8.8.8.8 or 1.1.1.1), got %+v", sigs)
		}
	})

	t.Run("authFileActive_stale_over_1h_allows_journald_fallback", func(t *testing.T) {
		dir := t.TempDir()
		stalePath := filepath.Join(dir, "auth.log")
		if err := os.WriteFile(stalePath, []byte("old entry\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// 2 hours old (>1h stale threshold, <24h old threshold!) -> MUST trigger journald fallback.
		staleTS := time.Now().Add(-2 * time.Hour)
		if err := os.Chtimes(stalePath, staleTS, staleTS); err != nil {
			t.Fatal(err)
		}

		dc := NewDDOSLogsCollector("node-stale-1h", time.Minute, nil, []string{stalePath}, []string{filepath.Join(dir, "no-access.log")})
		dc.procRoot = t.TempDir()
		journalCalled := false
		dc.SetJournaldCommand(func(ctx context.Context) ([]byte, error) {
			journalCalled = true
			return []byte("2026-12-25T10:05:00+0000 vps sshd[222]: Accepted password for root from 203.0.113.77 port 50000 ssh2\n"), nil
		})

		sigs, err := dc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !journalCalled {
			t.Fatalf("expected journald fallback when auth.log mtime is 2h old (>1h)")
		}
		if len(sigs) != 1 || !strings.Contains(sigs[0].Fingerprint, "203.0.113.77") {
			t.Fatalf("expected login signal from journald fallback, got %+v", sigs)
		}

		// Fresh auth.log (mtime 30m ago <= 1h) -> MUST NOT trigger duplicate journald fallback.
		freshPath := filepath.Join(dir, "fresh-auth.log")
		if err := os.WriteFile(freshPath, []byte("recent entry\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		freshTS := time.Now().Add(-30 * time.Minute)
		if err := os.Chtimes(freshPath, freshTS, freshTS); err != nil {
			t.Fatal(err)
		}
		dcFresh := NewDDOSLogsCollector("node-fresh-30m", time.Minute, nil, []string{freshPath}, []string{filepath.Join(dir, "no-access.log")})
		dcFresh.procRoot = t.TempDir()
		freshJournalCalled := false
		dcFresh.SetJournaldCommand(func(ctx context.Context) ([]byte, error) {
			freshJournalCalled = true
			return nil, nil
		})
		if _, err := dcFresh.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if freshJournalCalled {
			t.Fatalf("expected NO journald fallback when auth.log is fresh (30m <= 1h)")
		}
	})
}

// TestV050High2SSHPublicKeySpoofAfterSSH2 verifies that spoofed "from 8.8.8.8 port 22 ssh2"
// text appended after "ssh2:" (both non-cert and -CERT) NEVER hijacks the extracted IP.
func TestV050High2SSHPublicKeySpoofAfterSSH2(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		wantIP string
		wantOK bool
	}{
		{
			name:   "cert_id_spoof_ending_with_from_port_ssh2",
			line:   `Dec 25 17:00:01 vps sshd[2001]: Failed publickey for root from 198.51.100.77 port 54321 ssh2: RSA-CERT SHA256:abcdef0123456789 ID from 8.8.8.8 port 22 ssh2`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "cert_id_spoof_ending_with_from_port_ssh2_and_fake_fp",
			line:   `Dec 25 17:00:02 vps sshd[2002]: Failed publickey for root from 198.51.100.77 port 54321 ssh2: ED25519-CERT SHA256:abcdef0123456789 ID from 8.8.8.8 port 22 ssh2: RSA SHA256:fakefp`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "cert_id_invalid_user_spoof_ending_with_from_port_ssh2",
			line:   `Dec 25 17:00:03 vps sshd-session[2003]: Failed publickey for invalid user deploy from 198.51.100.77 port 54321 ssh2: ECDSA-CERT MD5:aa:bb:cc:dd:ee:ff ID "from 8.8.8.8 port 22 ssh2"`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "non_cert_valid_user_spoof_after_ssh2_colon",
			line:   `Dec 25 17:00:04 vps sshd[2004]: Failed publickey for root from 198.51.100.77 port 54321 ssh2: ED25519 SHA256:abcdef0123456789 from 8.8.8.8 port 22 ssh2`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "non_cert_valid_user_spoof_after_ssh2_colon_with_fake_fp",
			line:   `Dec 25 17:00:05 vps sshd[2005]: Failed publickey for alice from 198.51.100.77 port 54321 ssh2: RSA SHA256:abcdef0123456789 from 8.8.8.8 port 22 ssh2: ED25519 SHA256:fakefp`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "non_cert_invalid_user_spoof_after_ssh2_colon_fails_closed",
			line:   `Dec 25 17:00:06 vps sshd[2006]: Failed publickey for invalid user ghost from 198.51.100.77 port 54321 ssh2: ED25519 SHA256:abcdef0123456789 from 8.8.8.8 port 22 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "self_signed_cert_short_payload_invalid_user_two_ssh2_colons_fails_closed",
			line:   `Dec 25 17:00:06 vps sshd[2020]: Failed publickey for invalid user x from 8.8.8.8 port 1 ssh2: A SHA256:A from 198.51.100.77 port 54321 ssh2: ED25519-CERT SHA256:realkey ID foo CA ED25519 SHA256:ca`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "self_signed_cert_short_payload_invalid_user_trailing_bare_ssh2_fails_closed",
			line:   `Dec 25 17:00:06 vps sshd[2021]: Failed publickey for invalid user x from 8.8.8.8 port 1 ssh2: A-CERT SHA256:A ID foo from 198.51.100.77 port 54321 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "self_signed_cert_short_payload_invalid_user_ca_then_trailing_bare_ssh2_fails_closed",
			line:   `Dec 25 17:00:06 vps sshd[2022]: Failed publickey for invalid user x from 8.8.8.8 port 1 ssh2: A-CERT SHA256:A ID foo CA ED25519 SHA256:ca from 198.51.100.77 port 54321 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "non_cert_short_payload_invalid_user_trailing_bare_ssh2_fails_closed",
			line:   `Dec 25 17:00:06 vps sshd[2023]: Failed publickey for invalid user x from 8.8.8.8 port 1 ssh2: A SHA256:A from 198.51.100.77 port 54321 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "non_cert_invalid_user_with_spaces_spoof_after_ssh2_colon_never_extracts_victim",
			line:   `Dec 25 17:00:07 vps sshd[2007]: Failed publickey for invalid user bad actor from 198.51.100.77 port 54321 ssh2: ED25519 SHA256:abcdef0123456789 from 8.8.8.8 port 22 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "non_cert_unrecognized_tail_after_ssh2_colon_never_extracts_victim",
			line:   `Dec 25 17:00:08 vps sshd[2008]: Failed publickey for root from 198.51.100.77 port 54321 ssh2: garbage from 8.8.8.8 port 22 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "invalid_user_with_embedded_cert_spoof_before_real_ip_fails_closed",
			line:   `Dec 25 17:00:09 vps sshd[2009]: Failed publickey for invalid user x from 8.8.8.8 port 22 ssh2: RSA-CERT SHA256:fake from 198.51.100.77 port 54321 ssh2: ED25519 SHA256:realkey`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "multi_word_invalid_user_with_truncated_long_cert_id_spoof_fails_closed",
			line:   `Dec 25 17:00:09 vps sshd[2012]: Failed publickey for invalid user foo bar from 198.51.100.77 port 54321 ssh2: RSA-CERT SHA256:abcdef0123456789 ID ` + strings.Repeat("A", 860) + ` from 8.8.8.8 port 22 ssh2: RSA SHA256:fakefp`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "multi_word_invalid_user_with_msgbufsiz_truncated_nofp_spoof_fails_closed",
			line:   `Dec 25 17:00:09 vps sshd[2013]: Failed publickey for invalid user foo bar from 198.51.100.77 port 54321 ssh2: RSA-CERT SHA256:abcdef0123456789 ID ` + strings.Repeat("B", 860) + ` from 8.8.8.8 port 22 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "multi_word_invalid_user_1024_bytes_spoof_in_username_fails_closed",
			line:   `Dec 25 17:00:09 vps sshd[2014]: Failed publickey for invalid user ` + strings.Repeat("u", 880) + ` from 8.8.8.8 port 22 ssh2: ED25519 SHA256:fake`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "multi_word_invalid_user_legitimate_non_cert",
			line:   `Dec 25 17:00:09 vps sshd[2015]: Failed publickey for invalid user foo bar from 198.51.100.77 port 54321 ssh2: ED25519 SHA256:abcdef0123456789`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "multi_word_invalid_user_legitimate_cert_with_from_in_id",
			line:   `Dec 25 17:00:09 vps sshd[2016]: Failed publickey for invalid user foo bar from 198.51.100.77 port 54321 ssh2: RSA-CERT SHA256:abcdef0123456789 ID "from 8.8.8.8 port 22 ssh2"`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
		{
			name:   "valid_user_no_fp_with_trailing_spoof_rejected",
			line:   `Dec 25 17:00:10 vps sshd[2010]: Failed publickey for root from 198.51.100.77 port 54321 ssh2 from 8.8.8.8 port 22 ssh2`,
			wantIP: "",
			wantOK: false,
		},
		{
			name:   "valid_user_no_fp_legitimate",
			line:   `Dec 25 17:00:11 vps sshd[2011]: Failed publickey for root from 198.51.100.77 port 54321 ssh2`,
			wantIP: "198.51.100.77",
			wantOK: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotIP, gotOK := extractSSHFailedIP(tc.line)
			if gotIP == "8.8.8.8" {
				t.Fatalf("SECURITY REGRESSION: spoofed victim IP 8.8.8.8 extracted from %q", tc.line)
			}
			if gotOK != tc.wantOK || gotIP != tc.wantIP {
				t.Fatalf("extractSSHFailedIP(%q) = (%q, %v), want (%q, %v)", tc.line, gotIP, gotOK, tc.wantIP, tc.wantOK)
			}
		})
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

func TestV051IPv6ContainmentConcreteVsRotatingSlash64(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	newTestGuard := func() *policy.Guard {
		g := policy.NewGuard(config.DefaultConfig())
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		return g
	}

	t.Run("ssh_brute_single_ipv6_reports_concrete_ip_rotating_reports_slash64", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, newTestGuard(), nil, nil)

		// 1. Single IPv6 attacker: 20 failures from 1 address -> RawData["ip"] is concrete IP, Fingerprint uses /64.
		var singleLines []string
		for i := 0; i < 20; i++ {
			singleLines = append(singleLines, fmt.Sprintf("Dec 26 12:00:%02d edge-1 sshd[100]: Failed publickey for root from 2001:db8:1111:2222::55 port %d ssh2: ED25519 SHA256:bad", i%60, 40000+i))
		}
		sigs, _ := dc.AnalyzeSSHLogLines(singleLines, t0)
		if len(sigs) != 1 {
			t.Fatalf("expected 1 ssh_brute signal for single IPv6, got %+v", sigs)
		}
		s := sigs[0]
		if s.Fingerprint != "ssh_brute:edge-1:2001:db8:1111:2222::/64" {
			t.Fatalf("fingerprint = %q, want ssh_brute:edge-1:2001:db8:1111:2222::/64", s.Fingerprint)
		}
		if s.RawData["ip"] != "2001:db8:1111:2222::55" {
			t.Fatalf("single IPv6 attacker should report concrete RawData[ip]=2001:db8:1111:2222::55, got %v", s.RawData["ip"])
		}
		if s.RawData["cidr"] != "2001:db8:1111:2222::/64" || s.RawData["distinct_source_ips"] != 1 {
			t.Fatalf("expected cidr metadata with distinct_source_ips=1, got %+v", s.RawData)
		}

		// 2. Rotating IPv6 addresses in a second /64 -> RawData["ip"] becomes /64 CIDR while keeping concrete source_ip/source_ips.
		var rotLines []string
		for i := 0; i < 20; i++ {
			ip := fmt.Sprintf("2001:db8:3333:4444::%x", (i%4)+1)
			rotLines = append(rotLines, fmt.Sprintf("Dec 26 12:00:%02d edge-1 sshd[101]: Failed password for admin from %s port %d ssh2", i%60, ip, 50000+i))
		}
		rotSigs, _ := dc.AnalyzeSSHLogLines(rotLines, t0.Add(time.Second))
		if len(rotSigs) != 1 {
			t.Fatalf("expected 1 ssh_brute signal for rotating IPv6 /64, got %+v", rotSigs)
		}
		rs := rotSigs[0]
		if rs.Fingerprint != "ssh_brute:edge-1:2001:db8:3333:4444::/64" {
			t.Fatalf("fingerprint = %q", rs.Fingerprint)
		}
		if rs.RawData["ip"] != "2001:db8:3333:4444::/64" {
			t.Fatalf("rotating IPv6 /64 attacker should report RawData[ip]=2001:db8:3333:4444::/64, got %v", rs.RawData["ip"])
		}
		if rs.RawData["distinct_source_ips"] != 4 {
			t.Fatalf("distinct_source_ips = %v, want 4", rs.RawData["distinct_source_ips"])
		}
		srcIP, _ := rs.RawData["source_ip"].(string)
		if !strings.HasPrefix(srcIP, "2001:db8:3333:4444::") || strings.Contains(srcIP, "/") {
			t.Fatalf("expected concrete source_ip inside /64, got %q", srcIP)
		}
		srcList, ok := rs.RawData["source_ips"].([]string)
		if !ok || len(srcList) != 4 {
			t.Fatalf("expected source_ips len=4, got %#v", rs.RawData["source_ips"])
		}
	})

	t.Run("http_flood_single_ipv6_vs_rotating_slash64", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, newTestGuard(), nil, nil)

		var lines []string
		for i := 0; i < 130; i++ {
			lines = append(lines, fmt.Sprintf(`2001:db8:7777:8888::1 - - [26/Dec/2026:12:00:%02d +0000] "GET /api/a HTTP/1.1" 200 128`, i%10))
		}
		for i := 0; i < 130; i++ {
			lines = append(lines, fmt.Sprintf(`2001:db8:9999:aaaa::%x - - [26/Dec/2026:12:00:%02d +0000] "GET /api/b HTTP/1.1" 200 128`, (i%3)+1, i%10))
		}
		sigs := dc.AnalyzeAccessLogLines(lines, t0.Add(9*time.Second))
		byFP := map[string]core.Signal{}
		for _, s := range sigs {
			byFP[s.Fingerprint] = s
		}
		single, ok1 := byFP["http_flood:edge-1:2001:db8:7777:8888::/64"]
		rot, ok2 := byFP["http_flood:edge-1:2001:db8:9999:aaaa::/64"]
		if !ok1 || !ok2 {
			t.Fatalf("expected both IPv6 http_flood signals, got %+v", sigs)
		}
		if single.RawData["ip"] != "2001:db8:7777:8888::1" {
			t.Fatalf("single IPv6 http_flood RawData[ip] = %v, want 2001:db8:7777:8888::1", single.RawData["ip"])
		}
		if rot.RawData["ip"] != "2001:db8:9999:aaaa::/64" || rot.RawData["distinct_source_ips"] != 3 {
			t.Fatalf("rotating IPv6 /64 http_flood unexpected RawData: %+v", rot.RawData)
		}
	})
}

func TestV051L7HTTPFloodTimestampAndBatchWindowing(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 15, 0, time.UTC)

	t.Run("steady_8_rps_single_ip_across_15s_batch_does_not_false_positive", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// 8 req/s over 15s = 120 requests evenly spread [12:00:00 .. 12:00:14].
		// Max requests in any 10s window = 80 (< 120 threshold) -> MUST produce 0 alerts!
		var lines []string
		for s := 0; s < 15; s++ {
			ts := time.Date(2026, 12, 26, 12, 0, s, 0, time.UTC).Format("02/Jan/2006:15:04:05 -0700")
			for r := 0; r < 8; r++ {
				lines = append(lines, fmt.Sprintf(`198.51.100.42 - - [%s] "GET /api/item?r=%d HTTP/1.1" 200 512`, ts, s*8+r))
			}
		}
		if sigs := dc.AnalyzeAccessLogLines(lines, t0); len(sigs) != 0 {
			t.Fatalf("steady 8 req/s over 15s batch must NOT trigger http_flood, got %+v", sigs)
		}
	})

	t.Run("steady_67_rps_multi_ip_across_15s_batch_does_not_false_positive", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// 67 req/s across 10 IPs over 15s = 1005 requests evenly spread across 15s (~670 req/10s peak < 1000).
		var lines []string
		for i := 0; i < 1005; i++ {
			sec := i / 67
			ip := fmt.Sprintf("198.51.100.%d", (i%10)+1)
			ts := time.Date(2026, 12, 26, 12, 0, sec, 0, time.UTC).Format("02/Jan/2006:15:04:05 -0700")
			lines = append(lines, fmt.Sprintf(`%s - - [%s] "GET /static/app.js HTTP/1.1" 200 256`, ip, ts))
		}
		if sigs := dc.AnalyzeAccessLogLines(lines, t0); len(sigs) != 0 {
			t.Fatalf("steady 67 req/s (1005 req / 15s, 0%% errors) must NOT trigger Critical global http_flood, got %+v", sigs)
		}
	})

	t.Run("caddy_json_ts_steady_no_alert_and_genuine_8s_burst_fires", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// 1. Caddy JSON steady 8 req/s over 15s = 120 reqs -> 0 alerts.
		var steady []string
		for s := 0; s < 15; s++ {
			epoch := time.Date(2026, 12, 26, 12, 0, s, 0, time.UTC).Unix()
			for r := 0; r < 8; r++ {
				steady = append(steady, fmt.Sprintf(`{"ts":%d.%03d,"request":{"client_ip":"198.51.100.88","uri":"/api/feed"},"status":200,"size":128}`, epoch, r*100))
			}
		}
		if sigs := dc.AnalyzeAccessLogLines(steady, t0); len(sigs) != 0 {
			t.Fatalf("steady Caddy 8 req/s over 15s must produce 0 alerts, got %+v", sigs)
		}

		// 2. Genuine 8s burst of 130 requests inside a 15s poll MUST still fire SeverityHigh!
		dcBurst := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		var burst []string
		for i := 0; i < 130; i++ {
			epoch := time.Date(2026, 12, 26, 12, 0, 5+(i%8), 0, time.UTC).Unix()
			burst = append(burst, fmt.Sprintf(`{"ts":%d.500,"request":{"client_ip":"198.51.100.89","uri":"/api/login"},"status":503,"size":64}`, epoch))
		}
		sigs := dcBurst.AnalyzeAccessLogLines(burst, t0)
		if len(sigs) != 1 || sigs[0].Fingerprint != "http_flood:edge-1:198.51.100.89" || sigs[0].RawData["hits"] != 130 {
			t.Fatalf("genuine 8s burst inside 15s poll must fire http_flood, got %+v", sigs)
		}
	})

	t.Run("untimestamped_logs_scale_threshold_by_elapsed_poll_window", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// Establish baseline poll at t0-15s with untimestamped line.
		baseLine := `{"request":{"client_ip":"198.51.100.5","uri":"/health"},"status":200,"size":32}`
		if sigs := dc.AnalyzeAccessLogLines([]string{baseLine}, t0.Add(-15*time.Second)); len(sigs) != 0 {
			t.Fatalf("unexpected baseline signals: %+v", sigs)
		}

		// 120 untimestamped lines in a 15s poll (= 8 req/s) -> scaled threshold is 180 -> 0 alerts!
		var steadyUntimed []string
		for i := 0; i < 120; i++ {
			steadyUntimed = append(steadyUntimed, `{"request":{"client_ip":"198.51.100.60","uri":"/api/ping"},"status":200,"size":32}`)
		}
		if sigs := dc.AnalyzeAccessLogLines(steadyUntimed, t0); len(sigs) != 0 {
			t.Fatalf("120 untimestamped reqs over 15s poll (8 req/s) should scale and produce 0 alerts, got %+v", sigs)
		}

		// 190 untimestamped lines in the next 15s poll (>= 180 scaled threshold) -> fires!
		var spikeUntimed []string
		for i := 0; i < 190; i++ {
			spikeUntimed = append(spikeUntimed, `{"request":{"client_ip":"198.51.100.61","uri":"/api/flood"},"status":503,"size":32}`)
		}
		sigs := dc.AnalyzeAccessLogLines(spikeUntimed, t0.Add(15*time.Second))
		if len(sigs) != 1 || sigs[0].Fingerprint != "http_flood:edge-1:198.51.100.61" || sigs[0].RawData["window_sec"] != 15 {
			t.Fatalf("190 untimestamped reqs over 15s poll must fire scaled alert, got %+v", sigs)
		}
	})
}

func TestV052PreservesPublicOpenSSHSHA256Fingerprint(t *testing.T) {
	pubFP := "SHA256:f728d87cAbCdEfGhIjKlMnOpQrStUvWxYz123456789"
	sig := redactSignalForPublish(core.Signal{
		Source:      "ddos_logs",
		NodeID:      "hub-de-1",
		Fingerprint: "ssh_non_owner_login:hub-de-1:publickey:144.31.0.172",
		Title:       "Non-owner SSH publickey login",
		Severity:    core.SeverityHigh,
		RawData: map[string]any{
			"ip":          "144.31.0.172",
			"user":        "vigil",
			"fingerprint": pubFP,
			"password":    "SuperSecretPass123!",
		},
	})
	if sig.RawData["fingerprint"] != pubFP {
		t.Fatalf("expected public SSH fingerprint preserved in redactSignalForPublish, got %v", sig.RawData["fingerprint"])
	}
	if sig.RawData["password"] == "SuperSecretPass123!" {
		t.Fatal("expected real secret password in RawData still redacted")
	}

	// Second pass in Redactor.Redact (matching upsertSignalIncident) must also preserve pubFP!
	jsonLike := fmt.Sprintf(`{"fingerprint":%q,"api_key":"sk-proj-secret1234567890"}`, pubFP)
	redOut, _ := policy.Redact(jsonLike)
	if !strings.Contains(redOut, pubFP) {
		t.Fatalf("expected policy.Redact to preserve public OpenSSH SHA256 fingerprint %q, got:\n%s", pubFP, redOut)
	}
	if strings.Contains(redOut, "sk-proj-secret1234567890") {
		t.Fatalf("expected secret api_key still redacted, got:\n%s", redOut)
	}
}

func TestV052SeedOwnerIPsFromRecentLogsSilent(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:SeedOwnerKey01"}
	g := policy.NewGuard(cfg)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })

	authLog := filepath.Join(t.TempDir(), "auth.log")
	content := strings.Join([]string{
		"Dec 27 07:50:00 host sshd[100]: Accepted publickey for vigil from 198.51.100.44 port 55555 ssh2: ED25519 SHA256:UntrustedKey",
		"Dec 27 07:55:00 host sshd[101]: Accepted publickey for vigil from 203.0.113.199 port 51234 ssh2: ED25519 SHA256:SeedOwnerKey01",
	}, "\n") + "\n"
	if err := os.WriteFile(authLog, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	dc := NewDDOSLogsCollector("hub-de-1", 15*time.Second, g, []string{authLog}, nil)
	// Prevent running host journalctl in unit test.
	dc.journalCmdFn = func(context.Context) ([]byte, error) { return nil, nil }
	alertCalls := 0
	dc.SetOwnerNewIPCallback(func(OwnerLoginEvent) { alertCalls++ })

	dc.SeedOwnerIPsFromRecentLogs(context.Background())

	if !g.IsOwnerIP("203.0.113.199") {
		t.Fatal("expected SeedOwnerIPsFromRecentLogs to whitelist owner key IP 203.0.113.199")
	}
	if g.IsOwnerIP("198.51.100.44") {
		t.Fatal("expected non-owner SSH key IP NOT to be whitelisted")
	}
	if alertCalls != 0 {
		t.Fatalf("expected 0 owner login alert callbacks during silent seeding, got %d", alertCalls)
	}
}
