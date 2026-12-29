package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
)

func TestRedactorMasksSecretsAndPreservesHash8(t *testing.T) {
	openAIKey := "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	ghToken := "ghp_" + "1234567890abcdefghijklmnopQRSTUVWX"
	ghFine := "github_pat_" + "11ABCDEFG0123456789abcdef_GHIJKLMNOPQRSTUVWXYZ"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	tgToken := "123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\n-----END RSA PRIVATE KEY-----"
	dsn := "postgres://admin:SuperSecretPass123!@db.internal:5432/prod"
	highEnt := "x9K2mP7qR4tW8yB5vN3cF6jL1zH0dG4sQ"

	input := strings.Join([]string{
		"openai=" + openAIKey,
		"gh=" + ghToken,
		"gh2=" + ghFine,
		"aws=" + awsKey,
		"tg=" + tgToken,
		"jwt=" + jwt,
		"pem:\n" + pem,
		"dsn=" + dsn,
		"misc=" + highEnt,
		"safe=hello-world-status-ok",
	}, "\n")

	out, findings := Redact(input)
	if len(findings) < 8 {
		t.Fatalf("expected >= 8 findings, got %d (%+v)", len(findings), findings)
	}
	for _, secret := range []string{openAIKey, ghToken, ghFine, awsKey, tgToken, jwt, "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF", "SuperSecretPass123!", highEnt} {
		if strings.Contains(out, secret) {
			t.Fatalf("raw secret leaked in redacted output: %q\nfull output:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "[REDACTED:openai_key:"+SecretHash8(openAIKey)+"]") {
		t.Fatalf("expected hash8 placeholder for openai key, got:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED:github_token:"+SecretHash8(ghToken)+"]") {
		t.Fatalf("expected hash8 placeholder for github token")
	}
	if !strings.Contains(out, "[REDACTED:aws_key:"+SecretHash8(awsKey)+"]") {
		t.Fatalf("expected hash8 placeholder for aws key")
	}
	if !strings.Contains(out, "[REDACTED:telegram_token:"+SecretHash8(tgToken)+"]") {
		t.Fatalf("expected hash8 placeholder for telegram token")
	}
	if !strings.Contains(out, "[REDACTED:jwt:"+SecretHash8(jwt)+"]") {
		t.Fatalf("expected hash8 placeholder for jwt")
	}
	if !strings.Contains(out, "[REDACTED:pem_key:") {
		t.Fatalf("expected pem_key redaction")
	}
	if !strings.Contains(out, "postgres://admin:[REDACTED:dsn_password:"+SecretHash8("SuperSecretPass123!")+"]@db.internal:5432/prod") {
		t.Fatalf("expected DSN password-only redaction, got:\n%s", out)
	}
	if !strings.Contains(out, "safe=hello-world-status-ok") {
		t.Fatalf("expected benign text preserved")
	}
	if ent := ShannonEntropy(highEnt); ent < 4.1 {
		t.Fatalf("expected high entropy > 4.1, got %.2f", ent)
	}
}

func TestRedactorBroadKVAndBearerAndGuardIPv6ULA(t *testing.T) {
	input := strings.Join([]string{
		"DB_PASS=mySecret99",
		"PGPASSWORD=pgPass1234",
		"REDIS_PASS=redisPass1",
		"API_SECRET=apiSec9876",
		"Authorization: Bearer eyShortTok12345",
	}, "\n")
	out, findings := Redact(input)
	if len(findings) < 5 {
		t.Fatalf("expected >= 5 findings, got %d: %+v\nout=%s", len(findings), findings, out)
	}
	for _, raw := range []string{"mySecret99", "pgPass1234", "redisPass1", "apiSec9876", "eyShortTok12345"} {
		if strings.Contains(out, raw) {
			t.Fatalf("secret %q leaked in output: %s", raw, out)
		}
	}

	g := NewGuard(config.DefaultConfig())
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("fd00::/64")} })
	if !g.IsOwnerIP("fd00::42") {
		t.Fatalf("expected IPv6 ULA fd00::42 protected when WireGuard subnet fd00::/64 is assigned")
	}
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	if g.IsOwnerIP("fd00::42") {
		t.Fatalf("expected IPv6 ULA fd00::42 not protected when WireGuard is inactive")
	}
}

func TestRedactorBase64WithSlashesVsFilesystemPaths(t *testing.T) {
	b64Secret1 := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	b64Secret2 := "AbCdEf12/GhIjKl34/MnOpQr56/StUvWx78+90zQ"
	absPath := "/var/log/MyApp2026/Service_A1b2C3d4E5f6G7h8"
	customAbsPath := "/custom/Path_A1b2/Sub_C3d4/File_E5f6G7h8I9j0"
	relDotPath := "./rel/Path_A1b2/Sub_C3d4/File_E5f6G7h8I9j0"
	relVarPath := "var/lib/MyApp2026/Cache_A1b2C3d4E5f6G7h8"

	input := strings.Join([]string{
		"key1 " + b64Secret1,
		"key2 " + b64Secret2,
		"path1 " + absPath,
		"path2 " + customAbsPath,
		"path3 " + relDotPath,
		"path4 " + relVarPath,
	}, "\n")

	out, _ := Redact(input)

	for _, sec := range []string{b64Secret1, b64Secret2} {
		if strings.Contains(out, sec) {
			t.Fatalf("base64 secret with slashes %q leaked in redacted output:\n%s", sec, out)
		}
	}
	for _, p := range []string{absPath, customAbsPath, relDotPath, relVarPath} {
		if !strings.Contains(out, p) {
			t.Fatalf("legitimate filesystem path %q was falsely redacted:\n%s", p, out)
		}
	}
}

func TestRedactorJSONQuotedKeysAndHex256Secrets(t *testing.T) {
	hexSecret1 := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	hexSecret2 := "4a7d1ed414474e4033ac29ccb8653d9b2c1743a391305fbf367cf894946854f9"
	hexSafeFP := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	hexSafePrev := "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730"

	input := strings.Join([]string{
		`{"password": "MySecret123!", "api_key": "abc987654321"}`,
		`'client_secret': 'JsonSingleQuoteSecret1'`,
		`{"hmac_key": "` + hexSecret1 + `"}`,
		`CUSTOM_KEY=` + hexSecret2,
		`hub_fp=SHA256:` + hexSafeFP,
		`image=ghcr.io/vigil/app@sha256:` + hexSafeFP,
		`{"binary_sha256": "` + hexSafeFP + `", "prev_hash": "` + hexSafePrev + `", "hub_tls_cert_fp": "SHA256:` + hexSafeFP + `"}`,
	}, "\n")

	out, _ := Redact(input)

	for _, leaked := range []string{"MySecret123!", "abc987654321", "JsonSingleQuoteSecret1", hexSecret1, hexSecret2} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, `"password": "[REDACTED:kv_secret:`) {
		t.Fatalf("expected JSON password kv_secret placeholder, got:\n%s", out)
	}
	if !strings.Contains(out, `"api_key": "[REDACTED:kv_secret:`) {
		t.Fatalf("expected JSON api_key kv_secret placeholder, got:\n%s", out)
	}
	if !strings.Contains(out, "SHA256:"+hexSafeFP) {
		t.Fatalf("expected SHA256 fingerprint preserved, got:\n%s", out)
	}
	if !strings.Contains(out, "sha256:"+hexSafeFP) {
		t.Fatalf("expected lowercase sha256 digest preserved, got:\n%s", out)
	}
	if !strings.Contains(out, `"binary_sha256": "`+hexSafeFP+`"`) {
		t.Fatalf("expected binary_sha256 hash preserved, got:\n%s", out)
	}
	if !strings.Contains(out, `"prev_hash": "`+hexSafePrev+`"`) {
		t.Fatalf("expected prev_hash preserved, got:\n%s", out)
	}

	// Idempotency: redacting already-redacted output must not alter placeholders.
	out2, findings2 := Redact(out)
	if out2 != out || len(findings2) != 0 {
		t.Fatalf("redaction was not idempotent: findings=%+v\nout2=%s", findings2, out2)
	}
}

func TestRedactorRedisTokenApiKeyCookieCSRFFlagAndLongQuoted(t *testing.T) {
	r := NewRedactor()

	// 1. Password-only redis://:pass@ DSN
	redisIn := "REDIS_URL=redis://:MyRedisPass99!@127.0.0.1:6379/0 rediss://:AnotherSecret88@cache.internal:6380"
	redisOut, _ := r.Redact(redisIn)
	if strings.Contains(redisOut, "MyRedisPass99!") || strings.Contains(redisOut, "AnotherSecret88") {
		t.Fatalf("redis password leaked: %s", redisOut)
	}
	if !strings.Contains(redisOut, "redis://:[REDACTED:dsn_password:"+SecretHash8("MyRedisPass99!")+"]@127.0.0.1:6379/0") {
		t.Fatalf("unexpected redis DSN redaction: %s", redisOut)
	}

	// 2. Authorization: Token / ApiKey and JSON Token / ApiKey
	authIn := strings.Join([]string{
		`Authorization: Token TokSecret9988`,
		`Authorization: ApiKey KeySecret7766`,
		`{"Authorization": "Token JsonAuthTok55"}`,
		`{"Authorization": "ApiKey JsonAuthKey44"}`,
		`{"Token": "JsonFieldTok1234", "ApiKey": "JsonFieldApiKey5678"}`,
	}, "\n")
	authOut, _ := r.Redact(authIn)
	for _, secret := range []string{"TokSecret9988", "KeySecret7766", "JsonAuthTok55", "JsonAuthKey44", "JsonFieldTok1234", "JsonFieldApiKey5678"} {
		if strings.Contains(authOut, secret) {
			t.Fatalf("auth secret %q leaked in:\n%s", secret, authOut)
		}
	}
	if authOut2, _ := r.Redact(authOut); authOut2 != authOut {
		t.Fatalf("auth redaction not idempotent:\n1: %s\n2: %s", authOut, authOut2)
	}

	// 3. Cookie / Set-Cookie / CSRF / CLI --password
	miscIn := strings.Join([]string{
		`Cookie: a=1; session=CookieSecret123456; theme=dark`,
		`Set-Cookie: sid=SetCookieSecret9876; HttpOnly; Secure`,
		`{"cookie": "sid=JsonCookieSecret555", "csrf": "CsrfSecretValue777"}`,
		`csrf=PlainCsrfSecret8888`,
		`mysql -u root --password CliPassword99 --host 127.0.0.1`,
		`app --password "spaced cli secret 42" --password --help`,
	}, "\n")
	miscOut, _ := r.Redact(miscIn)
	for _, secret := range []string{
		"CookieSecret123456",
		"SetCookieSecret9876",
		"JsonCookieSecret555",
		"CsrfSecretValue777",
		"PlainCsrfSecret8888",
		"CliPassword99",
		"spaced cli secret 42",
	} {
		if strings.Contains(miscOut, secret) {
			t.Fatalf("cookie/csrf/cli secret %q leaked in:\n%s", secret, miscOut)
		}
	}
	if !strings.Contains(miscOut, "--host 127.0.0.1") || !strings.Contains(miscOut, "--password --help") {
		t.Fatalf("benign CLI flags altered unexpectedly:\n%s", miscOut)
	}
	if miscOut2, _ := r.Redact(miscOut); miscOut2 != miscOut {
		t.Fatalf("cookie/csrf/cli redaction not idempotent:\n1: %s\n2: %s", miscOut, miscOut2)
	}

	// 4. Quoted values > 4096 bytes (closed, escaped JSON, and unclosed) must NOT leak trailing bytes!
	longVal := strings.Repeat("Ab9#", 1500) + "TAIL_SECRET_MARKER_6000"
	longClosed := fmt.Sprintf(`password="%s" status="preserved_ok"`, longVal)
	longClosedOut, _ := r.Redact(longClosed)
	if strings.Contains(longClosedOut, "TAIL_SECRET_MARKER_6000") || strings.Contains(longClosedOut, "Ab9#Ab9#") {
		t.Fatalf("closed >4096-byte quoted secret leaked tail:\n%.200s...%.200s", longClosedOut, longClosedOut[max(0, len(longClosedOut)-200):])
	}
	if !strings.Contains(longClosedOut, `status="preserved_ok"`) {
		t.Fatalf("neighbor field lost after >4096-byte quoted secret: %s", longClosedOut)
	}
	if out2, _ := r.Redact(longClosedOut); out2 != longClosedOut {
		t.Fatalf("closed >4096-byte redaction not idempotent")
	}

	longEsc := fmt.Sprintf(`{\"token\":\"%s\",\"ok\":\"yes\"}`, longVal)
	longEscOut, _ := r.Redact(longEsc)
	if strings.Contains(longEscOut, "TAIL_SECRET_MARKER_6000") {
		t.Fatalf("escaped JSON >4096-byte secret leaked tail")
	}
	if !strings.Contains(longEscOut, `\"ok\":\"yes\"`) {
		t.Fatalf("escaped JSON neighbor lost: %s", longEscOut)
	}

	longUnclosed := fmt.Sprintf("token=\"%s\nnext_line=safe", longVal)
	longUnclosedOut, _ := r.Redact(longUnclosed)
	if strings.Contains(longUnclosedOut, "TAIL_SECRET_MARKER_6000") {
		t.Fatalf("unclosed >4096-byte secret leaked tail")
	}
	if !strings.Contains(longUnclosedOut, "\nnext_line=safe") {
		t.Fatalf("next line lost after unclosed >4096-byte secret: %s", longUnclosedOut)
	}
}

func TestRedactorBasicAuthTruncatedPEMAndPaddedBase64(t *testing.T) {
	r := NewRedactor()

	// 1. Authorization: Basic <credentials> alongside Bearer.
	basicIn := "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ= and Authorization: Bearer eyTokValue123456"
	basicOut, basicFindings := r.Redact(basicIn)
	if strings.Contains(basicOut, "YWRtaW46c3VwZXJzZWNyZXQ=") {
		t.Fatalf("Authorization Basic credentials were NOT redacted: %q", basicOut)
	}
	if strings.Contains(basicOut, "eyTokValue123456") {
		t.Fatalf("Authorization Bearer token was NOT redacted: %q", basicOut)
	}
	if !strings.Contains(basicOut, "Authorization: Basic [REDACTED:basic_auth:") {
		t.Fatalf("expected basic_auth redaction placeholder, got %q", basicOut)
	}
	if len(basicFindings) < 2 {
		t.Fatalf("expected >= 2 findings, got %+v", basicFindings)
	}

	// 2. Truncated PEM private-key blocks without closing -----END marker.
	truncPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\nMIIEowIBAAKCAQ\n2026-12-20 INFO safe trailing log line"
	pemOut, pemFindings := r.Redact(truncPEM)
	if strings.Contains(pemOut, "BEGIN RSA PRIVATE KEY") || strings.Contains(pemOut, "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn") {
		t.Fatalf("truncated PEM private key was NOT redacted: %q", pemOut)
	}
	if !strings.Contains(pemOut, "[REDACTED:pem_key:") {
		t.Fatalf("expected pem_key redaction placeholder, got %q", pemOut)
	}
	if !strings.Contains(pemOut, "2026-12-20 INFO safe trailing log line") {
		t.Fatalf("truncated PEM regex consumed unrelated trailing log line: %q", pemOut)
	}
	if len(pemFindings) == 0 {
		t.Fatalf("expected finding for truncated PEM block")
	}

	// JSON-embedded truncated PEM keeps JSON quote intact.
	jsonTrunc := `{"key":"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI1234567890abcdef"}`
	jsonOut, _ := r.Redact(jsonTrunc)
	if strings.Contains(jsonOut, "BEGIN EC PRIVATE KEY") || strings.Contains(jsonOut, "MHcCAQEEI1234567890abcdef") {
		t.Fatalf("JSON-embedded truncated PEM was NOT redacted: %q", jsonOut)
	}
	if !strings.HasSuffix(jsonOut, `"}`) {
		t.Fatalf("JSON-embedded truncated PEM corrupted closing quote: %q", jsonOut)
	}

	// 3. Padded base64 secrets (24-char with ==, 24-char with =, and 44-char with =):
	//    must redact entire secret INCLUDING trailing '=' / '==' padding.
	b64Cases := []string{
		"Ab3dEf7gHi9jKlMnOpQrSt==",
		"Ab3dEf7gHi9jKlMnOpQrStu=",
		"K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=",
	}
	for _, secret := range b64Cases {
		in := fmt.Sprintf("leaked value %q in log", secret)
		out, findings := r.Redact(in)
		if strings.Contains(out, secret) {
			t.Fatalf("padded base64 secret %q was NOT redacted: %q", secret, out)
		}
		if strings.Contains(out, "]=\"") || strings.Contains(out, "]==\"") {
			t.Fatalf("trailing base64 '=' padding leaked outside redaction placeholder for %q: %q", secret, out)
		}
		if len(findings) == 0 {
			t.Fatalf("expected finding for padded base64 secret %q", secret)
		}
	}

	// Ensure assignment '=' after a long key name is not swallowed when followed by a value.
	assignIn := `SomeLongMixedCaseKey1234="plain-value"`
	assignOut, _ := r.Redact(assignIn)
	if !strings.Contains(assignOut, `="plain-value"`) {
		t.Fatalf("assignment delimiter '=' was erroneously swallowed: %q", assignOut)
	}
}

func TestRedactorJSONQuotedBearerAndBasic(t *testing.T) {
	r := NewRedactor()
	cases := []struct {
		name    string
		input   string
		secret  string
		wantCls string
	}{
		{
			name:    "json double-quoted short bearer",
			input:   `{"Authorization": "Bearer tok99"}`,
			secret:  "tok99",
			wantCls: "bearer_token",
		},
		{
			name:    "json lowercase basic short",
			input:   `{"authorization": "Basic dXNlcjpw"}`,
			secret:  "dXNlcjpw",
			wantCls: "basic_auth",
		},
		{
			name:    "single-quoted bearer",
			input:   `{'Authorization': 'Bearer abcd12'}`,
			secret:  "abcd12",
			wantCls: "bearer_token",
		},
		{
			name:    "escaped json log bearer",
			input:   `msg="{\"Authorization\": \"Bearer s3cr3t\"}"`,
			secret:  "s3cr3t",
			wantCls: "bearer_token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, findings := r.Redact(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret %q leaked in redacted output: %s", tc.secret, out)
			}
			wantTag := "[REDACTED:" + tc.wantCls + ":" + SecretHash8(tc.secret) + "]"
			if !strings.Contains(out, wantTag) {
				t.Fatalf("expected %q in output, got %s", wantTag, out)
			}
			if len(findings) == 0 || findings[0].Class != tc.wantCls {
				t.Fatalf("expected finding class %q, got %+v", tc.wantCls, findings)
			}
			// Idempotent re-redaction must not corrupt placeholder.
			out2, _ := r.Redact(out)
			if out2 != out {
				t.Fatalf("re-redaction mutated placeholder: %q -> %q", out, out2)
			}
		})
	}
}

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

func TestRedactorKVSecretQuotedSpacesAndEscapes(t *testing.T) {
	r := NewRedactor()

	t.Run("double_and_single_quoted_with_spaces_and_escapes", func(t *testing.T) {
		input := strings.Join([]string{
			`password="my secret \"pass\" phrase" status=ok user="alice smith"`,
			`DB_PASSWORD='correct \'horse\' battery staple' host=10.0.0.5`,
			`api_key="multi word api key 9876" note="benign text"`,
			`password="truncated_secret_9999`,
			`password="my super secret truncated phrase`,
			`token='ab cd ef gh ij kl mn`,
			`status=next_line_preserved`,
		}, "\n")

		out, findings := r.Redact(input)

		for _, leaked := range []string{
			"my secret",
			"phrase",
			"battery staple",
			"multi word api key 9876",
			"truncated_secret_9999",
			"my super secret truncated",
			"ab cd ef gh ij kl mn",
		} {
			if strings.Contains(out, leaked) {
				t.Fatalf("secret substring %q leaked in output:\n%s", leaked, out)
			}
		}
		for _, preserved := range []string{
			`status=ok user="alice smith"`,
			`host=10.0.0.5`,
			`note="benign text"`,
			`status=next_line_preserved`,
		} {
			if !strings.Contains(out, preserved) {
				t.Fatalf("benign substring %q was unexpectedly altered:\n%s", preserved, out)
			}
		}
		wantPW := `password="[REDACTED:kv_secret:` + SecretHash8(`my secret \"pass\" phrase`) + `]"`
		if !strings.Contains(out, wantPW) {
			t.Fatalf("expected %s in output:\n%s", wantPW, out)
		}
		wantDB := `DB_PASSWORD='[REDACTED:kv_secret:` + SecretHash8(`correct \'horse\' battery staple`) + `]'`
		if !strings.Contains(out, wantDB) {
			t.Fatalf("expected %s in output:\n%s", wantDB, out)
		}
		wantUnclosed := `password="[REDACTED:kv_secret:` + SecretHash8(`my super secret truncated phrase`) + `]`
		if !strings.Contains(out, wantUnclosed) {
			t.Fatalf("expected unclosed multi-word secret redacted as %s in output:\n%s", wantUnclosed, out)
		}
		wantUnclosedSingle := `token='[REDACTED:kv_secret:` + SecretHash8(`ab cd ef gh ij kl mn`) + `]`
		if !strings.Contains(out, wantUnclosedSingle) {
			t.Fatalf("expected unclosed single-quoted multi-word secret redacted as %s in output:\n%s", wantUnclosedSingle, out)
		}
		if len(findings) < 6 {
			t.Fatalf("expected >= 6 findings, got %d: %+v", len(findings), findings)
		}

		// Strict idempotency on second pass.
		out2, findings2 := r.Redact(out)
		if out2 != out || len(findings2) != 0 {
			t.Fatalf("second pass not idempotent:\npass1: %s\npass2: %s\nfindings2: %+v", out, out2, findings2)
		}
	})

	t.Run("json_and_escaped_json_quoted_secrets_preserve_valid_json", func(t *testing.T) {
		rawEscapedSnippet := `log line {\"password\":\"my secret pass\",\"user\":\"bob\"}`
		escOut, _ := r.Redact(rawEscapedSnippet)
		if strings.Contains(escOut, "my secret pass") {
			t.Fatalf("escaped JSON secret leaked: %s", escOut)
		}
		if !strings.Contains(escOut, `\"user\":\"bob\"`) {
			t.Fatalf("benign neighbor field altered: %s", escOut)
		}
		if escOut2, _ := r.Redact(escOut); escOut2 != escOut {
			t.Fatalf("escaped JSON snippet not idempotent:\n1: %s\n2: %s", escOut, escOut2)
		}

		secretWithQuotes := `my secret "pass" phrase`
		secretWithTrailingSlash := `secret path value\`
		inner, err := json.Marshal(map[string]string{
			"password":    secretWithQuotes,
			"client_key":  "not-secret-label",
			"auth_token":  secretWithTrailingSlash,
			"description": "normal user description",
		})
		if err != nil {
			t.Fatalf("marshal inner: %v", err)
		}
		outer, err := json.Marshal(map[string]string{
			"nested": string(inner),
		})
		if err != nil {
			t.Fatalf("marshal outer: %v", err)
		}

		out, _ := r.Redact(string(outer))
		for _, leaked := range []string{"my secret", "phrase", "secret path value"} {
			if strings.Contains(out, leaked) {
				t.Fatalf("nested escaped JSON secret %q leaked:\n%s", leaked, out)
			}
		}

		var outerMap map[string]string
		if err := json.Unmarshal([]byte(out), &outerMap); err != nil {
			t.Fatalf("outer JSON corrupted after redaction: %v\n%s", err, out)
		}
		var innerMap map[string]string
		if err := json.Unmarshal([]byte(outerMap["nested"]), &innerMap); err != nil {
			t.Fatalf("inner JSON corrupted after redaction: %v\n%s", err, outerMap["nested"])
		}
		if !strings.HasPrefix(innerMap["password"], "[REDACTED:kv_secret:") {
			t.Fatalf("nested password not redacted: %q", innerMap["password"])
		}
		if !strings.HasPrefix(innerMap["auth_token"], "[REDACTED:kv_secret:") {
			t.Fatalf("nested auth_token not redacted: %q", innerMap["auth_token"])
		}
		if innerMap["description"] != "normal user description" {
			t.Fatalf("benign description altered: %q", innerMap["description"])
		}
		if out2, _ := r.Redact(out); out2 != out {
			t.Fatalf("nested JSON redaction not idempotent:\n1: %s\n2: %s", out, out2)
		}
	})

	t.Run("benign_text_not_redacted", func(t *testing.T) {
		benignLines := []string{
			`error="invalid password" user="alice"`,
			`password_hint="my dog likes running in the park"`,
			`password_policy: "minimum 12 characters required"`,
			`password="" api_key="short"`,
			`password="        " token="   "`,
			`msg="failed to verify password: user alice attempted login from 10.0.0.1"`,
		}
		for _, line := range benignLines {
			out, findings := r.Redact(line)
			if out != line || len(findings) != 0 {
				t.Fatalf("benign line was falsely redacted:\nin:  %s\nout: %s\nfindings: %+v", line, out, findings)
			}
		}
	})

	t.Run("adversarial_long_input_no_backtracking", func(t *testing.T) {
		build := func(reps int) string {
			var sb strings.Builder
			sb.WriteString(`password="`)
			for i := 0; i < reps; i++ {
				sb.WriteString(`a\"`)
			}
			return sb.String()
		}

		// Measure 4x scaling (1k -> 4k repeats) to confirm linear O(n) time without backtracking.
		small := build(1000)
		large := build(4000)

		t0 := time.Now()
		_, _ = r.Redact(small)
		dSmall := time.Since(t0)

		t1 := time.Now()
		out, _ := r.Redact(large)
		dLarge := time.Since(t1)

		if dLarge > 3*time.Second {
			t.Fatalf("redaction of adversarial input (%d bytes) took %v (want < 3s)", len(large), dLarge)
		}
		// Allow generous scheduling slack for tiny dSmall while catching quadratic (>= 16x) blowup.
		if dSmall > 5*time.Millisecond && dLarge > dSmall*10 {
			t.Fatalf("super-linear redaction time: 1k=%v, 4k=%v", dSmall, dLarge)
		}
		out2, _ := r.Redact(out)
		if strings.Contains(out2, "[REDACTED:[REDACTED:") {
			t.Fatalf("nested redaction placeholder produced")
		}
	})

	// Ensure concurrent Redact calls with quoted secrets are race-free.
	t.Run("concurrent_idempotent", func(t *testing.T) {
		sample := `password="my secret \"pass\" phrase" {\"token\":\"another secret value\"}`
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				o1, _ := r.Redact(sample)
				o2, _ := r.Redact(o1)
				if o1 != o2 || strings.Contains(o1, "my secret") || strings.Contains(o1, "another secret") {
					t.Errorf("unexpected concurrent redaction output: o1=%q o2=%q", o1, o2)
				}
			}()
		}
		wg.Wait()
	})
}

func TestV052RedactMapValue(t *testing.T) {
	red, findings := RedactMapValue("password", "SuperSecretPass123!")
	if red == "SuperSecretPass123!" || !strings.HasPrefix(red, "[REDACTED:kv_secret:") || len(findings) != 1 {
		t.Fatalf("RedactMapValue(password) = (%q, %+v), want kv_secret redaction", red, findings)
	}
	if again, f2 := RedactMapValue("password", red); again != red || len(f2) != 0 {
		t.Fatalf("RedactMapValue placeholder altered: (%q, %+v)", again, f2)
	}
	if safe, f3 := RedactMapValue("user", "vigil"); safe != "vigil" || len(f3) != 0 {
		t.Fatalf("RedactMapValue(user, vigil) = (%q, %+v), want unchanged", safe, f3)
	}
}
