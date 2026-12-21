package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
)

func TestAnalyzeDiskHygieneReadOnlyAndPlan(t *testing.T) {
	var step atomic.Int32
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if step.Add(1) == 1 {
			resp := map[string]any{
				"id": "chatcmpl-1",
				"choices": []any{
					map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "tc-1",
									"type": "function",
									"function": map[string]any{
										"name":      "inspect_disk_usage",
										"arguments": "{}",
									},
								},
							},
						},
					},
				},
				"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 15},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		verdict := `{"verdict":"benign","risk_level":"low","confidence":0.92,"summary":"Found 500 MiB reclaimable APT cache.","recommended_action":"resolve","proposed_plan":"Run clean_cache apt_clean on /var/cache/apt/archives."}`
		resp := map[string]any{
			"id": "chatcmpl-2",
			"choices": []any{
				map[string]any{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": verdict,
					},
				},
			},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 45},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mockLLM.Close()

	var readHits, writeHits atomic.Int32
	reg := newMockRegistry(
		&mockTool{
			spec: core.ToolSpec{
				Name:           "inspect_disk_usage",
				Description:    "stub disk inspect",
				Mode:           core.ToolModeReadOnly,
				ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
			},
			fn: func(_ context.Context, _ json.RawMessage) (string, error) {
				readHits.Add(1)
				return `{"filesystem":{"mount":"/","used_pct":84.0},"candidates":[{"op":"apt_clean","target":"/var/cache/apt/archives","size_bytes":524288000,"safety":"safe_system_cache"}],"protected_data_dirs":[],"reclaimable_total_bytes":524288000}`, nil
			},
		},
		&mockTool{
			spec: core.ToolSpec{
				Name:           "clean_cache",
				Description:    "stub clean cache",
				Mode:           core.ToolModeAction,
				ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
			},
			fn: func(_ context.Context, _ json.RawMessage) (string, error) {
				writeHits.Add(1)
				return `{"ok":true}`, nil
			},
		},
	)

	mem := store.NewMemoryStore()
	router := llm.NewRouter(config.ProviderConfig{
		Preset:  "custom",
		BaseURL: mockLLM.URL,
		Model:   "test-model",
		APIKey:  "sk-test",
	}, mem)
	eng := New(router, reg, mem, nil)

	inc, err := eng.AnalyzeDiskHygiene(context.Background(), "node-1")
	if err != nil {
		t.Fatalf("AnalyzeDiskHygiene: %v", err)
	}
	if inc == nil {
		t.Fatal("expected non-nil incident")
	}
	if inc.Source != "disk_hygiene" {
		t.Fatalf("Source = %q, want disk_hygiene", inc.Source)
	}
	if inc.ProposedPlan == "" {
		t.Fatalf("expected non-empty ProposedPlan, got %+v", inc)
	}
	if !strings.Contains(inc.Evidence, `"apt_clean|/var/cache/apt/archives"`) {
		t.Fatalf("expected safe_cache_targets in Evidence, got %s", inc.Evidence)
	}
	if readHits.Load() != 1 {
		t.Fatalf("expected inspect_disk_usage called once, got %d", readHits.Load())
	}
	if writeHits.Load() != 0 || reg.actionCalled.Load() {
		t.Fatalf("AnalyzeDiskHygiene must stay read-only; writeHits=%d actionCalled=%v", writeHits.Load(), reg.actionCalled.Load())
	}
}

func TestAnalyzeDiskHygieneTier0FallbackNoLLM(t *testing.T) {
	reg := newMockRegistry(
		&mockTool{
			spec: core.ToolSpec{
				Name:           "inspect_disk_usage",
				Description:    "stub disk inspect",
				Mode:           core.ToolModeReadOnly,
				ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
			},
			fn: func(_ context.Context, _ json.RawMessage) (string, error) {
				return `{"filesystem":{"mount":"/","used_pct":87.5},"candidates":[{"op":"apt_clean","target":"/var/cache/apt/archives","size_bytes":262144000,"safety":"safe_system_cache"}],"protected_data_dirs":[{"path":"/var/lib/postgresql","size_bytes":1073741824}],"reclaimable_total_bytes":262144000}`, nil
			},
		},
	)
	mem := store.NewMemoryStore()
	eng := New(nil, reg, mem, nil)

	inc, err := eng.AnalyzeDiskHygiene(context.Background(), "node-0")
	if err != nil {
		t.Fatalf("AnalyzeDiskHygiene Tier-0: %v", err)
	}
	if inc == nil || inc.Source != "disk_hygiene" || !inc.CanResolve || inc.ProposedPlan == "" {
		t.Fatalf("unexpected Tier-0 disk hygiene incident: %+v", inc)
	}
	if !strings.Contains(inc.Evidence, `"safe_cache_targets"`) || !strings.Contains(inc.Evidence, `"apt_clean|/var/cache/apt/archives"`) {
		t.Fatalf("expected safe_cache_targets in Tier-0 Evidence, got %s", inc.Evidence)
	}
}

func TestActionTargetScopeCleanCacheAndPatchPackage(t *testing.T) {
	ctx := context.Background()

	// 1. clean_cache must be REJECTED on non-disk incidents (e.g. services or vulns).
	for _, src := range []string{"services", "vulns"} {
		nonDisk := &core.Incident{
			ID:       "inc-" + src,
			NodeID:   "n1",
			Source:   src,
			Evidence: `{"safe_cache_targets":["apt_clean|/var/cache/apt/archives"]}`,
		}
		sc := buildActionTargetScope(nonDisk, SanitizedEvidence{}, core.ActionResolve)
		if err := sc.verifyActionCall(ctx, nil, nonDisk.ID, core.ToolCall{
			Name:      "clean_cache",
			Arguments: `{"op":"apt_clean"}`,
		}); err == nil {
			t.Errorf("expected clean_cache rejected on source=%q", src)
		}
	}

	// 2. On disk_hygiene incident, ONLY collector-verified (op, target) pairs are accepted.
	diskInc := &core.Incident{
		ID:       "inc-disk-1",
		NodeID:   "n1",
		Source:   "disk_hygiene",
		Title:    "Disk & Cache Hygiene",
		Evidence: `{"source":"disk_hygiene","safe_cache_targets":["apt_clean|/var/cache/apt/archives","pkg_cache_clean|/root/.cache/pip","tmp_stale_clean|/tmp"]}`,
	}
	diskScope := buildActionTargetScope(diskInc, SanitizedEvidence{}, core.ActionResolve)

	for _, c := range []core.ToolCall{
		{Name: "clean_cache", Arguments: `{"op":"apt_clean"}`},
		{Name: "clean_cache", Arguments: `{"op":"pkg_cache_clean","target":"/root/.cache/pip"}`},
		{Name: "clean_cache", Arguments: `{"op":"tmp_stale_clean","target":"/tmp"}`},
	} {
		if err := diskScope.verifyActionCall(ctx, nil, diskInc.ID, c); err != nil {
			t.Errorf("expected verified clean_cache %s allowed, got %v", c.Arguments, err)
		}
	}
	for _, bad := range []core.ToolCall{
		{Name: "clean_cache", Arguments: `{"op":"journal_vacuum"}`},
		{Name: "clean_cache", Arguments: `{"op":"pkg_cache_clean","target":"/root/.cache/uv"}`},
		{Name: "clean_cache", Arguments: `{"op":"pkg_cache_clean","target":"/etc"}`},
		{Name: "clean_cache", Arguments: `{"op":"tmp_stale_clean","target":"/var/log"}`},
	} {
		if err := diskScope.verifyActionCall(ctx, nil, diskInc.ID, bad); err == nil {
			t.Errorf("expected unverified/disallowed clean_cache %s rejected", bad.Arguments)
		}
	}

	// 3. patch_package remains bound to collector-verified vuln package.
	vulnInc := &core.Incident{
		ID:       "inc-vuln-1",
		NodeID:   "n1",
		Source:   "vulns",
		Title:    "CVE in openssl",
		Evidence: `{"pkg":"openssl"}`,
	}
	vulnScope := buildActionTargetScope(vulnInc, SanitizedEvidence{}, core.ActionResolve)
	if err := vulnScope.verifyActionCall(ctx, nil, vulnInc.ID, core.ToolCall{
		Name:      "patch_package",
		Arguments: `{"package":"openssl"}`,
	}); err != nil {
		t.Errorf("expected verified patch_package openssl allowed, got %v", err)
	}
	if err := vulnScope.verifyActionCall(ctx, nil, vulnInc.ID, core.ToolCall{
		Name:      "patch_package",
		Arguments: `{"package":"openssh-server"}`,
	}); err == nil {
		t.Errorf("expected unreferenced patch_package openssh-server rejected")
	}
}
