package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactorEscapedJSONKVAndHex256(t *testing.T) {
	r := NewRedactor()
	const (
		pwSecret   = "secret1234"
		apiSecret  = "my_api_key_9876"
		hexSecret  = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
		safeSHA256 = "f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f00"
	)

	inner, err := json.Marshal(map[string]string{
		"password":     pwSecret,
		"api_key":      apiSecret,
		"hmac_secret":  hexSecret,
		"session_seed": hexSecret,
		"sha256":       safeSHA256,
	})
	if err != nil {
		t.Fatalf("marshal inner: %v", err)
	}
	outerBytes, err := json.Marshal(map[string]string{
		"body": string(inner),
		"log":  "POSTGRES_PASSWORD=supersecret99\nUSER=admin",
	})
	if err != nil {
		t.Fatalf("marshal outer: %v", err)
	}
	input := string(outerBytes)

	out, findings := r.Redact(input)

	for _, leaked := range []string{pwSecret, apiSecret, hexSecret, "supersecret99"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, safeSHA256) {
		t.Fatalf("safe sha256 hash was unexpectedly redacted:\n%s", out)
	}

	// Verify both outer and nested JSON remain valid JSON (escaped quotes preserved intact).
	var outerParsed map[string]string
	if err := json.Unmarshal([]byte(out), &outerParsed); err != nil {
		t.Fatalf("redacted outer JSON is invalid: %v\n%s", err, out)
	}
	var innerParsed map[string]string
	if err := json.Unmarshal([]byte(outerParsed["body"]), &innerParsed); err != nil {
		t.Fatalf("redacted nested JSON is invalid: %v\n%s", err, outerParsed["body"])
	}
	if got, want := innerParsed["password"], "[REDACTED:kv_secret:"+SecretHash8(pwSecret)+"]"; got != want {
		t.Fatalf("nested password = %q, want %q", got, want)
	}
	if got, want := innerParsed["api_key"], "[REDACTED:kv_secret:"+SecretHash8(apiSecret)+"]"; got != want {
		t.Fatalf("nested api_key = %q, want %q", got, want)
	}
	if got, want := innerParsed["hmac_secret"], "[REDACTED:kv_secret:"+SecretHash8(hexSecret)+"]"; got != want {
		t.Fatalf("nested hmac_secret = %q, want %q", got, want)
	}
	if got, want := innerParsed["session_seed"], "[REDACTED:hex_secret:"+SecretHash8(hexSecret)+"]"; got != want {
		t.Fatalf("nested session_seed = %q, want %q", got, want)
	}
	if got := innerParsed["sha256"]; got != safeSHA256 {
		t.Fatalf("nested sha256 = %q, want %q", got, safeSHA256)
	}
	wantLog := "POSTGRES_PASSWORD=[REDACTED:kv_secret:" + SecretHash8("supersecret99") + "]\nUSER=admin"
	if outerParsed["log"] != wantLog {
		t.Fatalf("log field = %q, want %q", outerParsed["log"], wantLog)
	}
	if len(findings) < 4 {
		t.Fatalf("expected >= 4 findings, got %d: %+v", len(findings), findings)
	}

	// Re-redacting must be strictly idempotent.
	out2, _ := r.Redact(out)
	if out2 != out {
		t.Fatalf("re-redaction was not idempotent:\nfirst:  %s\nsecond: %s", out, out2)
	}
}
