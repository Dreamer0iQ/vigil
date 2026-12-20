package policy

import (
	"strings"
	"testing"
)

func FuzzRedactorRedact(f *testing.F) {
	seeds := []string{
		"",
		"normal log line: user logged in from 10.0.0.1 at /var/log/auth.log",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\n-----END RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI1234567890abcdef0123456789abcdef\n...[truncated]",
		"postgres://vigil:SuperS3cr3tPass!@db.internal:5432/vigil?sslmode=require",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=",
		`{"api_key":"sk-proj-abcdefghijklmnopqrstuvwxyz123456","token":"ghp_1234567890abcdefghij1234567890abcdef"}`,
		"AWS key AKIAIOSFODNN7EXAMPLE and telegram 123456789:ABCDefghIJKLmnopQRSTuvwxYZ0123456789",
		"padded24=Ab3dEf7gHi9jKlMnOpQrSt== padded44=K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=",
		"/var/lib/vigil/snapshots/act-abcdef123456.json",
		`{"binary_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`,
		`password="my secret \"pass\" phrase" user="alice"`,
		`{\"password\":\"my secret pass\",\"user\":\"bob\"}`,
		`DB_PASSWORD='correct \'horse\' battery staple'`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	r := NewRedactor()
	f.Fuzz(func(t *testing.T, input string) {
		out, findings := r.Redact(input)
		for _, finding := range findings {
			if finding.Class == "" {
				t.Fatalf("empty finding class for input %q", input)
			}
			if len(finding.Hash8) != 8 {
				t.Fatalf("invalid Hash8 %q (len %d) for input %q", finding.Hash8, len(finding.Hash8), input)
			}
		}
		// Second pass must never panic and must not corrupt existing [REDACTED:...] placeholders.
		out2, _ := r.Redact(out)
		if strings.Contains(out2, "[REDACTED:[REDACTED:") {
			t.Fatalf("double-redacted placeholder produced: %q", out2)
		}
	})
}

func BenchmarkRedactorRedact(b *testing.B) {
	r := NewRedactor()
	sample := strings.Join([]string{
		`2026-12-20T12:00:00Z INFO auth service started path=/var/lib/vigil/config.yaml`,
		`DSN=postgres://vigil:SuperS3cr3tPass123@10.0.0.5:5432/vigil`,
		`Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2aWdpbCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`,
		`Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=`,
		`{"api_key":"sk-proj-abcdefghijklmnopqrstuvwxyz123456","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`,
		`secret_b64=Ab3dEf7gHi9jKlMnOpQrSt==`,
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
	}, "\n")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, findings := r.Redact(sample)
		if len(out) == 0 || len(findings) == 0 {
			b.Fatalf("unexpected empty redaction result")
		}
	}
}
