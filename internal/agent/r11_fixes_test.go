package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
)

func TestRecoverTruncatedVerdictJSON(t *testing.T) {
	// 1. Exact real-world DeepSeek truncation: fenced JSON cut mid-proposed_plan.
	fencedTruncated := "```json\n" +
		`{"severity":"high","verdict":"misconfig","summary":"No compromise evidence found, but sshd permits root password login.","can_resolve":false,"recommended_action":"manual","proposed_plan":"1) Disable PermitRootLogin. 2) Remove fz152`
	if _, ok := parseVerdictStrict(fencedTruncated, core.SeverityInfo); ok {
		t.Fatal("parseVerdictStrict must reject truncated JSON")
	}
	v := parseVerdict(fencedTruncated, core.SeverityInfo)
	if v.Severity != core.SeverityHigh {
		t.Fatalf("Severity = %q, want high", v.Severity)
	}
	if v.Verdict != core.VerdictMisconfig {
		t.Fatalf("Verdict = %q, want misconfig", v.Verdict)
	}
	if strings.Contains(v.Summary, "```") {
		t.Fatalf("Summary must not contain raw markdown fences: %q", v.Summary)
	}
	if v.Summary != "No compromise evidence found, but sshd permits root password login." {
		t.Fatalf("Summary = %q", v.Summary)
	}
	if !strings.HasPrefix(v.ProposedPlan, "1) Disable PermitRootLogin.") || !strings.HasSuffix(v.ProposedPlan, "...[truncated]") {
		t.Fatalf("ProposedPlan = %q, want partial plan marked truncated", v.ProposedPlan)
	}

	// 2. Truncated mid-key / primitive after valid fields -> recover via last top-level comma.
	cutMidKey := `{"severity":"critical","verdict":"compromise","summary":"active backdoor","can_resolve":false,"recommended_action":"freeze","propos`
	v2 := parseVerdict(cutMidKey, core.SeverityInfo)
	if v2.Severity != core.SeverityCritical || v2.Verdict != core.VerdictCompromise || v2.RecommendedAction != core.ActionFreeze {
		t.Fatalf("unexpected cutMidKey verdict: %+v", v2)
	}
	if v2.Summary != "active backdoor" {
		t.Fatalf("cutMidKey Summary = %q", v2.Summary)
	}

	// 3. Truncated string ending in a dangling odd backslash escape.
	cutEscape := `{"severity":"warn","verdict":"misconfig","summary":"check path C:\\temp\`
	v3 := parseVerdict(cutEscape, core.SeverityInfo)
	if v3.Severity != core.SeverityWarn || !strings.Contains(v3.Summary, "check path") || !strings.HasSuffix(v3.Summary, "...[truncated]") {
		t.Fatalf("unexpected cutEscape verdict: %+v", v3)
	}

	// 4. Braced preamble (app@{1}) before truncated JSON must still recover.
	withPreamble := `Checked unit app@{1} and saw issue: {"severity":"high","verdict":"attack","summary":"brute force active","recommended_action":"contain","proposed_plan":"block 203.0.113.9`
	v4 := parseVerdict(withPreamble, core.SeverityInfo)
	if v4.Severity != core.SeverityHigh || v4.Verdict != core.VerdictAttack || v4.RecommendedAction != core.ActionContain {
		t.Fatalf("unexpected withPreamble verdict: %+v", v4)
	}

	// 5. Non-JSON prose with braces must NOT falsely recover.
	if _, ok := recoverTruncatedVerdictJSON("Investigating {app} no json here", core.SeverityWarn); ok {
		t.Fatal("expected recoverTruncatedVerdictJSON to reject non-JSON prose")
	}
}

func TestRunSanitizePassExpandedMaxTokensAndFailClosed(t *testing.T) {
	st := store.NewMemoryStore()
	var capturedMaxTokens atomic.Int32
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if mt, ok := body["max_tokens"].(float64); ok {
			capturedMaxTokens.Store(int32(mt))
		}
		w.Header().Set("Content-Type", "application/json")
		if callCount.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"summary\":\"150 CVEs prioritized\",\"observed_entities\":[\"openssl\",\"nginx\"],\"observed_services\":[\"nginx\"],\"suspected_kind\":\"vuln_scan\"}"}}],"usage":{"prompt_tokens":200,"completion_tokens":60}}`))
			return
		}
		// Malformed truncated response must still fail closed.
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"length","message":{"role":"assistant","content":"{\"summary\":\"cut off mid-array\",\"observed_entities\":[\"CVE-2026-"}}],"usage":{"prompt_tokens":200,"completion_tokens":2048}}`))
	}))
	defer srv.Close()

	router := llm.NewRouter(config.ProviderConfig{Preset: "custom", BaseURL: srv.URL, Model: "m"}, st)
	eng := New(router, newMockRegistry(), st, bus.New())
	stepNum := 0

	okRes, err := eng.runSanitizePass(context.Background(), router, "inc_1", "n1", "150 vulns payload", &stepNum)
	if err != nil {
		t.Fatalf("runSanitizePass(ok): %v", err)
	}
	if int(capturedMaxTokens.Load()) != sanitizeMaxTokens {
		t.Fatalf("sanitize max_tokens = %d, want %d", capturedMaxTokens.Load(), sanitizeMaxTokens)
	}
	if len(okRes.InjectionSignals) != 0 || okRes.SuspectedKind != "vuln_scan" {
		t.Fatalf("unexpected sanitized result: %+v", okRes)
	}

	failRes, err := eng.runSanitizePass(context.Background(), router, "inc_2", "n1", "150 vulns payload", &stepNum)
	if err != nil {
		t.Fatalf("runSanitizePass(malformed): %v", err)
	}
	if len(failRes.InjectionSignals) != 1 || failRes.InjectionSignals[0] != "sanitizer_parse_failed" {
		t.Fatalf("expected fail-closed sanitizer_parse_failed, got %+v", failRes)
	}
}

func TestCollectorEvidenceAccumulatorCheckPersistenceEnvelopeAndArray(t *testing.T) {
	accEnv := newCollectorEvidenceAccumulator()
	accEnv.ObserveToolOutput("check_persistence", `{"status":"findings_detected","findings_count":1,"findings":[{"rule":"suspicious_exec","file":"/proc/4321/exe"}]}`)
	if !accEnv.HasTargets() {
		t.Fatal("expected envelope format check_persistence to capture PID 4321")
	}
	if encoded := accEnv.EncodeJSON("threat_hunt"); !strings.Contains(encoded, "4321") {
		t.Fatalf("expected PID 4321 in encoded evidence, got %s", encoded)
	}

	accArr := newCollectorEvidenceAccumulator()
	accArr.ObserveToolOutput("check_persistence", `[{"rule":"suspicious_exec","file":"/proc/9876/exe"}]`)
	if !accArr.HasTargets() {
		t.Fatal("expected legacy bare array check_persistence to capture PID 9876")
	}
	if encoded := accArr.EncodeJSON("threat_hunt"); !strings.Contains(encoded, "9876") {
		t.Fatalf("expected PID 9876 in encoded evidence, got %s", encoded)
	}
}
