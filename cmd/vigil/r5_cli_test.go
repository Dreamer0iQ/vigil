//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

type fakeRePinStore struct {
	nodes         map[string]*core.NodeInfo
	incidents     map[string]core.Incident
	getErr        error
	listErr       error
	listErrStatus string
	updateErr     error
	upsertErr     error
	closed        bool
}

func (f *fakeRePinStore) GetNode(_ context.Context, id string) (*core.NodeInfo, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	n, ok := f.nodes[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := *n
	return &cp, nil
}

func (f *fakeRePinStore) UpsertNode(_ context.Context, node *core.NodeInfo) error {
	if f.upsertErr != nil {
		return f.upsertErr
	}
	cp := *node
	f.nodes[node.ID] = &cp
	return nil
}

func (f *fakeRePinStore) ListIncidents(_ context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	if f.listErr != nil && (f.listErrStatus == "" || f.listErrStatus == filter.Status) {
		return nil, f.listErr
	}
	var out []core.Incident
	for _, inc := range f.incidents {
		if filter.NodeID != "" && inc.NodeID != filter.NodeID {
			continue
		}
		if filter.Status != "" && inc.Status != filter.Status {
			continue
		}
		out = append(out, inc)
	}
	return out, nil
}

func (f *fakeRePinStore) UpdateIncidentStatus(_ context.Context, id, status string) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	inc, ok := f.incidents[id]
	if !ok {
		return core.ErrNotFound
	}
	inc.Status = status
	f.incidents[id] = inc
	return nil
}

func (f *fakeRePinStore) Close() error {
	f.closed = true
	return nil
}

func TestOfflineRePinFailClosedAndIncidentHandling(t *testing.T) {
	ctx := context.Background()
	validSHA := strings.Repeat("a1", 32)
	upperSHA := strings.ToUpper(validSHA)

	// 1. Invalid SHA-256 must be rejected before touching the store.
	stBad := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"node-1": {ID: "node-1", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("00", 32)},
		},
	}
	for _, bad := range []string{"abc123", strings.Repeat("z", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		if _, _, _, err := rePinNodeOffline(ctx, stBad, "node-1", bad); err == nil {
			t.Fatalf("expected error for invalid sha256 %q, got nil", bad)
		}
	}
	if stBad.nodes["node-1"].Status != core.NodeStatusTampered {
		t.Fatalf("invalid sha256 modified node status: %q", stBad.nodes["node-1"].Status)
	}

	// 2. DB error on ListIncidents MUST fail closed and NEVER clear NodeStatusTampered.
	stErr := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"node-err": {ID: "node-err", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("11", 32)},
		},
		listErr:       errors.New("postgres timeout"),
		listErrStatus: core.IncidentStatusResolving,
	}
	if _, _, _, err := rePinNodeOffline(ctx, stErr, "node-err", validSHA); err == nil {
		t.Fatalf("expected error when ListIncidents fails")
	}
	if stErr.nodes["node-err"].Status != core.NodeStatusTampered {
		t.Fatalf("fail-open bug: ListIncidents error cleared NodeStatusTampered to %q", stErr.nodes["node-err"].Status)
	}

	// 3. DB error on UpdateIncidentStatus MUST fail closed and NEVER clear NodeStatusTampered.
	stUpdErr := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"node-upd": {ID: "node-upd", Status: core.NodeStatusTampered},
		},
		incidents: map[string]core.Incident{
			"inc-bin": {ID: "inc-bin", NodeID: "node-upd", Fingerprint: "binary_sha256:node-upd", Status: core.IncidentStatusOpen},
		},
		updateErr: errors.New("write failed"),
	}
	if _, _, _, err := rePinNodeOffline(ctx, stUpdErr, "node-upd", validSHA); err == nil {
		t.Fatalf("expected error when UpdateIncidentStatus fails")
	}
	if stUpdErr.nodes["node-upd"].Status != core.NodeStatusTampered {
		t.Fatalf("fail-open bug: UpdateIncidentStatus error cleared NodeStatusTampered to %q", stUpdErr.nodes["node-upd"].Status)
	}

	// 4. Open log_tampering or resolving node_identity_tampered MUST keep NodeStatusTampered
	// while still resolving binary_sha256 incidents (open + resolving) and pinning the hash.
	for _, tc := range []struct {
		name     string
		tamperFP string
		tamperSt string
	}{
		{"open_log_tampering", "log_tampering:node-keep", core.IncidentStatusOpen},
		{"resolving_identity_tamper", "node_identity_tampered:node-keep", core.IncidentStatusResolving},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeRePinStore{
				nodes: map[string]*core.NodeInfo{
					"node-keep": {ID: "node-keep", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("22", 32)},
				},
				incidents: map[string]core.Incident{
					"inc-bin-open":      {ID: "inc-bin-open", NodeID: "node-keep", Fingerprint: "binary_sha256:node-keep", Status: core.IncidentStatusOpen},
					"inc-bin-resolving": {ID: "inc-bin-resolving", NodeID: "node-keep", Fingerprint: "binary_sha256:node-keep", Status: core.IncidentStatusResolving},
					"inc-non-bin":       {ID: "inc-non-bin", NodeID: "node-keep", Fingerprint: tc.tamperFP, Status: tc.tamperSt},
				},
			}
			node, resolved, keptTampered, err := rePinNodeOffline(ctx, st, "node-keep", upperSHA)
			if err != nil {
				t.Fatalf("rePinNodeOffline: %v", err)
			}
			if !keptTampered || node.Status != core.NodeStatusTampered || st.nodes["node-keep"].Status != core.NodeStatusTampered {
				t.Fatalf("expected NodeStatusTampered to remain due to %s, got status=%q kept=%v", tc.tamperFP, node.Status, keptTampered)
			}
			if node.BinarySHA256 != validSHA {
				t.Fatalf("expected lowercased sha256 %q, got %q", validSHA, node.BinarySHA256)
			}
			if resolved != 2 {
				t.Fatalf("expected 2 resolved binary incidents (open+resolving), got %d", resolved)
			}
			if st.incidents["inc-bin-open"].Status != core.IncidentStatusResolved ||
				st.incidents["inc-bin-resolving"].Status != core.IncidentStatusResolved {
				t.Fatalf("expected both open & resolving binary incidents resolved: %+v", st.incidents)
			}
			if st.incidents["inc-non-bin"].Status != tc.tamperSt {
				t.Fatalf("non-binary tamper incident should remain %q, got %q", tc.tamperSt, st.incidents["inc-non-bin"].Status)
			}
		})
	}

	// 5. Clean tampered node (only binary_sha256 open+resolving incidents) transitions to offline
	// and resolves both incidents, exercised end-to-end via runNodesRePin fallback.
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Web.Listen = "127.0.0.1:1" // unreachable so runNodesRePin falls back to offline DB
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	stClean := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"edge-ok": {ID: "edge-ok", Status: core.NodeStatusTampered, BinarySHA256: strings.Repeat("33", 32)},
		},
		incidents: map[string]core.Incident{
			"b1": {ID: "b1", NodeID: "edge-ok", Fingerprint: "binary_sha256:edge-ok", Status: core.IncidentStatusOpen},
			"b2": {ID: "b2", NodeID: "edge-ok", Fingerprint: "binary_sha256:edge-ok", Status: core.IncidentStatusResolving},
		},
	}
	origOpen := rePinStoreOpenFn
	rePinStoreOpenFn = func(_ context.Context, _ string) (rePinStore, error) {
		return stClean, nil
	}
	t.Cleanup(func() { rePinStoreOpenFn = origOpen })

	if err := runNodesRePin(cfgPath, []string{"edge-ok", "--sha256", upperSHA}); err != nil {
		t.Fatalf("runNodesRePin offline fallback failed: %v", err)
	}
	if !stClean.closed {
		t.Fatalf("expected offline store to be closed")
	}
	if stClean.nodes["edge-ok"].Status != core.NodeStatusOffline {
		t.Fatalf("expected clean node status=offline, got %q", stClean.nodes["edge-ok"].Status)
	}
	if stClean.nodes["edge-ok"].BinarySHA256 != validSHA {
		t.Fatalf("expected sha256=%q, got %q", validSHA, stClean.nodes["edge-ok"].BinarySHA256)
	}
	if stClean.incidents["b1"].Status != core.IncidentStatusResolved || stClean.incidents["b2"].Status != core.IncidentStatusResolved {
		t.Fatalf("expected both open & resolving binary incidents resolved, got %+v", stClean.incidents)
	}
}

type fakeStatusStore struct {
	counts map[string]int
	spend  *core.DailySpend
	closed bool
}

func (f *fakeStatusStore) CountIncidentsByStatus(context.Context) (map[string]int, error) {
	return f.counts, nil
}

func (f *fakeStatusStore) GetDailySpend(context.Context, string) (*core.DailySpend, error) {
	return f.spend, nil
}

func (f *fakeStatusStore) Close() error {
	f.closed = true
	return nil
}

func TestStatusJSONIncludesDBMetricsAndInstallShCompat(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "solo.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "prod-eu-1"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "postgres"
	cfg.Provider.DailyBudgetUSD = 5.0
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	fakeSt := &fakeStatusStore{
		counts: map[string]int{
			core.IncidentStatusOpen:      2,
			core.IncidentStatusResolving: 1,
			core.IncidentStatusResolved:  9,
		},
		spend: &core.DailySpend{
			Date:     time.Now().UTC().Format("2006-01-02"),
			TotalUSD: 0.3456,
		},
	}
	origOpen := statusStoreOpenFn
	statusStoreOpenFn = func(_ context.Context, _ string) (statusStore, error) {
		return fakeSt, nil
	}
	t.Cleanup(func() { statusStoreOpenFn = origOpen })

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runStatus(cfgPath, []string{"--json"})
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if runErr != nil {
		t.Fatalf("runStatus --json failed: %v", runErr)
	}
	if !fakeSt.closed {
		t.Fatalf("expected statusStore to be closed")
	}

	raw := buf.String()
	// Ensure install.sh top-level keys appear once with exact values.
	if strings.Count(raw, `"role"`) != 1 || strings.Count(raw, `"node_name"`) != 1 || strings.Count(raw, `"data_dir"`) != 1 {
		t.Fatalf("expected unique role/node_name/data_dir keys for install.sh compatibility, got: %s", raw)
	}

	var parsed struct {
		Role           string   `json:"role"`
		NodeName       string   `json:"node_name"`
		DataDir        string   `json:"data_dir"`
		Status         string   `json:"status"`
		CPUPct         float64  `json:"cpu_pct"`
		MemPct         float64  `json:"mem_pct"`
		DiskPct        float64  `json:"disk_pct"`
		ListeningPorts int      `json:"listening_ports"`
		OpenIncidents  *int     `json:"open_incidents"`
		DailySpendUSD  *float64 `json:"daily_spend_usd"`
		DailyBudgetUSD float64  `json:"daily_budget_usd"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json %q: %v", raw, err)
	}
	if parsed.Role != "solo" || parsed.NodeName != "prod-eu-1" || parsed.DataDir != cfg.DataDir {
		t.Fatalf("identity mismatch: %+v", parsed)
	}
	if parsed.Status == "" {
		t.Fatalf("expected non-empty survival status")
	}
	if parsed.OpenIncidents == nil || *parsed.OpenIncidents != 3 {
		t.Fatalf("expected open_incidents=3 (open+resolving), got %v", parsed.OpenIncidents)
	}
	if parsed.DailySpendUSD == nil || *parsed.DailySpendUSD != 0.3456 {
		t.Fatalf("expected daily_spend_usd=0.3456, got %v", parsed.DailySpendUSD)
	}
	if parsed.DailyBudgetUSD != 5.0 {
		t.Fatalf("expected daily_budget_usd=5.0, got %v", parsed.DailyBudgetUSD)
	}
}

func TestLogFormatJSONAndEnv(t *testing.T) {
	var jsonBuf bytes.Buffer
	jLog := slog.New(newLogHandler(&jsonBuf, slog.LevelInfo, "json"))
	jLog.Info("hello vigil", "node", "edge-1")

	var payload map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &payload); err != nil {
		t.Fatalf("expected valid JSON log line, got %q: %v", jsonBuf.String(), err)
	}
	if payload["msg"] != "hello vigil" || payload["node"] != "edge-1" {
		t.Fatalf("unexpected JSON log payload: %v", payload)
	}

	var textBuf bytes.Buffer
	tLog := slog.New(newLogHandler(&textBuf, slog.LevelInfo, "text"))
	tLog.Info("hello text", "node", "edge-2")
	if !strings.Contains(textBuf.String(), `msg="hello text"`) || !strings.Contains(textBuf.String(), "node=edge-2") {
		t.Fatalf("unexpected text log output: %q", textBuf.String())
	}

	t.Setenv("VIGIL_LOG_FORMAT", "json")
	if err := configureLogger("info", ""); err != nil {
		t.Fatalf("configureLogger with VIGIL_LOG_FORMAT=json failed: %v", err)
	}
	if _, ok := slog.Default().Handler().(*slog.JSONHandler); !ok {
		t.Fatalf("expected *slog.JSONHandler when VIGIL_LOG_FORMAT=json, got %T", slog.Default().Handler())
	}

	// Flag overrides env.
	if err := configureLogger("info", "text"); err != nil {
		t.Fatalf("configureLogger flag override to text failed: %v", err)
	}
	if _, ok := slog.Default().Handler().(*slog.TextHandler); !ok {
		t.Fatalf("expected *slog.TextHandler when --log-format=text overrides env, got %T", slog.Default().Handler())
	}
}
