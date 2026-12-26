package collector

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
)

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

// TestV050High13LogIntegrityFullHash256MiBWaitErrAndNoEntropyFallback covers:
//  1. >16 MiB logs stream full SHA-256 up to 256 MiB (eliminating the 25/50/75% blindspot).
//  2. Above logFullHashMaxBytes, dense stride hashing covers arbitrary off-quartile edits.
//  3. waitErr is checked fail-closed when prefixHash is empty.
//  4. Missing zstd/xz binaries fail closed against magic+random-byte decoys (both truncated and inode_swap).
func TestV050High13LogIntegrityFullHash256MiBWaitErrAndNoEntropyFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("over_16MiB_uses_full_streaming_sha256_catches_37pct_middle_edit", func(t *testing.T) {
		if maxFullHashLogBytes != 256<<20 {
			t.Fatalf("maxFullHashLogBytes = %d, want %d (256 MiB)", maxFullHashLogBytes, 256<<20)
		}
		dir := t.TempDir()
		logPath := filepath.Join(dir, "over16m.log")
		// 17 MiB (> old 16 MiB ceiling, well under 256 MiB ceiling).
		const size = 17 << 20
		chunk := bytes.Repeat([]byte("Dec 25 17:10:00 host sshd[1]: Failed password for root from 203.0.113.1 port 1234 ssh2\n"), 128)
		f, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		written := 0
		for written < size {
			w := chunk
			if written+len(w) > size {
				w = w[:size-written]
			}
			n, werr := f.Write(w)
			if werr != nil {
				_ = f.Close()
				t.Fatal(werr)
			}
			written += n
		}
		_ = f.Close()

		ic := NewIntrusionCollector("node-17m", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings on initial 17 MiB baseline, got %+v", fs)
		}

		ic.mu.Lock()
		st := ic.logStates[logPath]
		ic.mu.Unlock()
		if st.FullHash == "" || st.FullLen != size {
			t.Fatalf("expected full streaming SHA-256 for 17 MiB file, got fullHash=%q fullLen=%d", st.FullHash, st.FullLen)
		}

		// Equal-size in-place edit at 37% (~6.29 MiB) — previously in the blindspot between 25% and 50%!
		fw, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.WriteAt([]byte("SCRUBBED37"), (size*37)/100); err != nil {
			_ = fw.Close()
			t.Fatal(err)
		}
		_ = fw.Close()

		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "in_place_tamper" || fs[0].Severity != core.SeverityCritical {
			t.Fatalf("expected CRITICAL in_place_tamper on 37%% edit of 17 MiB file, got %+v", fs)
		}
	})

	t.Run("above_threshold_dense_stride_catches_non_quartile_edit", func(t *testing.T) {
		origLimit := logFullHashMaxBytes
		logFullHashMaxBytes = 32 * 1024
		t.Cleanup(func() { logFullHashMaxBytes = origLimit })

		dir := t.TempDir()
		logPath := filepath.Join(dir, "dense.log")
		content := bytes.Repeat([]byte("B"), 128*1024)
		if err := os.WriteFile(logPath, content, 0o644); err != nil {
			t.Fatal(err)
		}

		ic := NewIntrusionCollector("node-dense", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("baseline findings: %+v", fs)
		}

		// Edit at 12.5% (16 KiB of 128 KiB) — outside 25%/50%/75%!
		fw, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.WriteAt([]byte("TAMPERED12"), 16*1024+128)
		_ = fw.Close()

		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "in_place_tamper" {
			t.Fatalf("expected in_place_tamper on 12.5%% edit under dense stride hashing, got %+v", fs)
		}
	})

	t.Run("waitErr_checked_fail_closed_when_prefixHash_empty", func(t *testing.T) {
		dir := t.TempDir()
		binDir := t.TempDir()
		archive := filepath.Join(dir, "syslog.1.zst")
		if err := os.WriteFile(archive, []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Mock zstd that writes 1 KiB of data (> minReq=256) and then exits 1 (corrupt trailer/CRC).
		zstdFail := filepath.Join(binDir, "zstd")
		failScript := "#!/bin/sh\nhead -c 1024 /dev/zero\nexit 1\n"
		if err := os.WriteFile(zstdFail, []byte(failScript), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		handled, valid := hasValidExternalCompressedSiblingContinuity(archive, "zstd", 4096, "", 0)
		if !handled || valid {
			t.Fatalf("expected (handled=true, valid=false) when decompressor exits non-zero with empty prefixHash, got (%v, %v)", handled, valid)
		}

		// Mock zstd that writes 1 KiB and exits 0 MUST pass.
		okScript := "#!/bin/sh\nhead -c 1024 /dev/zero\nexit 0\n"
		if err := os.WriteFile(zstdFail, []byte(okScript), 0o755); err != nil {
			t.Fatal(err)
		}
		handled, valid = hasValidExternalCompressedSiblingContinuity(archive, "zstd", 4096, "", 0)
		if !handled || !valid {
			t.Fatalf("expected (handled=true, valid=true) when decompressor exits 0 with empty prefixHash, got (%v, %v)", handled, valid)
		}
	})

	t.Run("missing_zstd_and_xz_binaries_fail_closed_against_random_byte_decoys", func(t *testing.T) {
		// Isolate PATH to an empty dir so NEITHER zstd NOR xz exists!
		emptyBin := t.TempDir()
		t.Setenv("PATH", emptyBin)

		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		plain := bytes.Repeat([]byte("Dec 25 17:20:00 host sshd[99]: Failed password for root from 203.0.113.9 port 5555 ssh2\n"), 200)

		cases := []struct {
			ext   string
			magic []byte
		}{
			{ext: ".1.zst", magic: []byte{0x28, 0xb5, 0x2f, 0xfd}},
			{ext: ".1.xz", magic: []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}},
		}

		for _, tc := range cases {
			ic := NewIntrusionCollector("node-nobin", time.Minute, nil, nil, []string{logPath})
			ic.SetJournaldChecker(func(context.Context) bool { return true })
			sibling := logPath + tc.ext

			// 1. Truncate + random-byte decoy MUST alert CRITICAL truncated.
			if err := os.WriteFile(logPath, plain, 0o644); err != nil {
				t.Fatal(err)
			}
			_ = ic.AuditLogIntegrity(ctx)
			decoy := append(append([]byte(nil), tc.magic...), deterministicHighEntropyBytes(8192)...)
			if err := os.WriteFile(sibling, decoy, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(logPath, 0); err != nil {
				t.Fatal(err)
			}
			fs := ic.AuditLogIntegrity(ctx)
			if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
				t.Fatalf("ext %s (no binary): expected CRITICAL truncated against random decoy, got %+v", tc.ext, fs)
			}
			_ = os.Remove(sibling)

			// 2. Inode swap + random-byte decoy MUST alert CRITICAL inode_swap.
			if err := os.WriteFile(logPath, plain, 0o644); err != nil {
				t.Fatal(err)
			}
			_ = ic.AuditLogIntegrity(ctx)
			if err := os.WriteFile(sibling, decoy, 0o644); err != nil {
				t.Fatal(err)
			}
			replacement := logPath + ".replacement"
			if err := os.WriteFile(replacement, []byte("new log\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(replacement, logPath); err != nil {
				t.Fatal(err)
			}
			fsSwap := ic.AuditLogIntegrity(ctx)
			if len(fsSwap) != 1 || fsSwap[0].Kind != "inode_swap" || fsSwap[0].Severity != core.SeverityCritical {
				t.Fatalf("ext %s (no binary): expected CRITICAL inode_swap against random decoy, got %+v", tc.ext, fsSwap)
			}
			_ = os.Remove(sibling)
		}
	})
}

// TestV050LowExposureIptablesWaitFlag verifies GetFirewallStatus passes "-w 5" to iptables.
func TestV050LowExposureIptablesWaitFlag(t *testing.T) {
	binDir := t.TempDir()
	argsFile := filepath.Join(binDir, "iptables.args")
	fakeIptables := filepath.Join(binDir, "iptables")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\necho '-P INPUT ACCEPT'\n"
	if err := os.WriteFile(fakeIptables, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// Restrict PATH to binDir only so ufw/nft are absent and iptables fallback is invoked.
	t.Setenv("PATH", binDir)

	out := GetFirewallStatus(context.Background())
	if !strings.Contains(out, "=== iptables ===") || !strings.Contains(out, "-P INPUT ACCEPT") {
		t.Fatalf("unexpected GetFirewallStatus output: %q", out)
	}
	gotArgsBytes, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read recorded iptables args: %v", err)
	}
	gotArgs := strings.Split(strings.TrimSpace(string(gotArgsBytes)), "\n")
	wantArgs := []string{"-w", "5", "-S"}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("iptables args = %q, want %q", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("iptables arg[%d] = %q, want %q (all=%q)", i, gotArgs[i], wantArgs[i], gotArgs)
		}
	}
}
