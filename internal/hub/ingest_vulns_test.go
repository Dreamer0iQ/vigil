package hub

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/core"
	"vigil/internal/store"
)

type recordingVulnSyncCall struct {
	count    int
	complete bool
}

type recordingVulnStore struct {
	*store.MemoryStore
	mu    sync.Mutex
	calls []recordingVulnSyncCall
}

func (r *recordingVulnStore) SyncNodeVulns(ctx context.Context, nodeID string, findings []core.VulnFinding, complete bool) (int64, error) {
	r.mu.Lock()
	r.calls = append(r.calls, recordingVulnSyncCall{count: len(findings), complete: complete})
	r.mu.Unlock()
	return r.MemoryStore.SyncNodeVulns(ctx, nodeID, findings, complete)
}

func (r *recordingVulnStore) drainCalls() []recordingVulnSyncCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordingVulnSyncCall, len(r.calls))
	copy(out, r.calls)
	r.calls = nil
	return out
}

func TestHandleNodeTelemetrySingleAndMultiChunkVulnCapAndSanitization(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := &recordingVulnStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	// Seed a pre-existing open vuln that must NOT be reconciled/wiped when an
	// incoming single-chunk or multi-chunk payload exceeds maxVulnBatchIDs.
	now := time.Now().UTC()
	const seedID = "cap-node:CVE-SEED-0001:seedpkg@1.0"
	if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{{
		ID:         seedID,
		NodeID:     "cap-node",
		CVE:        "CVE-SEED-0001",
		Pkg:        "seedpkg",
		Version:    "1.0",
		Status:     core.VulnStatusOpen,
		DetectedAt: now,
		UpdatedAt:  now,
	}}); err != nil {
		t.Fatalf("seed vuln: %v", err)
	}

	syncedCh := make(chan struct{}, 8)
	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnNodeVulnsSynced: func(_ context.Context, _ string, _ []core.VulnFinding) {
			select {
			case syncedCh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("cap-node")
	_, priv, _ := GenerateKeyPair()
	conn, nonce := dialAndHello(t, ctx, wsURL, "cap-node", tok, priv, strings.Repeat("d", 64))
	defer conn.Close(websocket.StatusNormalClosure, "")

	sendTelemetry := func(tp TelemetryPayload) {
		t.Helper()
		tp.NodeID = "cap-node"
		tp.SessionNonce = nonce
		tp.TS = time.Now().UTC()
		sig := SignBytes(priv, canonicalTelemetryBytes(tp))
		env, err := marshalEnvelope(MsgNodeTelemetry, "", "cap-node", tp, sig)
		if err != nil {
			t.Fatalf("marshalEnvelope: %v", err)
		}
		env.Nonce = nonce
		env.TS = tp.TS
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("wsjson.Write: %v", err)
		}
	}

	// 1. Oversized single-chunk payload (5150 vulns > maxVulnBatchIDs=5000):
	//    must persist at most 5000 new vulns with complete=false AND must NOT wipe pre-existing seedID.
	oversized := make([]core.VulnFinding, maxVulnBatchIDs+150)
	for i := range oversized {
		oversized[i] = core.VulnFinding{
			CVE:     fmt.Sprintf("CVE-2026-%05d", i),
			Pkg:     "pkg",
			Version: "1.0",
			Status:  core.VulnStatusFixed, // server must force open
		}
	}
	sendTelemetry(TelemetryPayload{
		Vulns:          oversized,
		VulnChunkCount: 1,
		VulnChunkIndex: 0,
		VulnsComplete:  true,
	})
	select {
	case <-syncedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for single-chunk oversized vuln sync")
	}

	calls := st.drainCalls()
	if len(calls) != 1 || calls[0].count != maxVulnBatchIDs || calls[0].complete {
		t.Fatalf("single-chunk SyncNodeVulns calls = %+v, want [{count:%d complete:false}]", calls, maxVulnBatchIDs)
	}
	if seed, err := st.GetVuln(ctx, seedID); err != nil || seed.Status != core.VulnStatusOpen {
		t.Fatalf("pre-existing seed vuln must stay open on truncated single-chunk payload, got %+v err=%v", seed, err)
	}
	if _, err := st.GetVuln(ctx, fmt.Sprintf("cap-node:CVE-2026-%05d:pkg@1.0", maxVulnBatchIDs-1)); err != nil {
		t.Fatalf("expected vuln #%d persisted, got err=%v", maxVulnBatchIDs-1, err)
	}
	if _, err := st.GetVuln(ctx, fmt.Sprintf("cap-node:CVE-2026-%05d:pkg@1.0", maxVulnBatchIDs)); err == nil {
		t.Fatalf("expected vuln beyond maxVulnBatchIDs cap to be dropped")
	}

	// 2. Field sanitization & UTF-8 boundary truncation BEFORE ID construction and persistence.
	longUTF8 := func(n int) string {
		return strings.Repeat("ж", n) // 2 bytes per rune in UTF-8
	}
	dirty := core.VulnFinding{
		ID:           "other-node:spoofed",
		NodeID:       "other-node",
		CVE:          "  CVE-2026-DIRTY\x00\r\n" + longUTF8(80),
		Pkg:          "pkg\x00\n" + longUTF8(200),
		Version:      "1.0\r\n" + longUTF8(100),
		PatchVersion: "1.1\x00\n" + longUTF8(100),
		Ecosystem:    "Debian\r\n" + longUTF8(60),
		Service:      "nginx\x00\r\n" + longUTF8(200),
		Summary:      "bad\x00summary " + longUTF8(1500),
		Status:       core.VulnStatusAccepted,
	}
	sendTelemetry(TelemetryPayload{
		Vulns:          []core.VulnFinding{dirty},
		VulnChunkCount: 1,
		VulnChunkIndex: 0,
		VulnsComplete:  true,
	})
	select {
	case <-syncedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for sanitized single-chunk vuln sync")
	}
	st.drainCalls()

	openAfterClean, err := st.ListVulns(ctx, "cap-node", core.VulnStatusOpen)
	if err != nil {
		t.Fatalf("ListVulns after clean sync: %v", err)
	}
	if len(openAfterClean) != 1 {
		t.Fatalf("expected exactly 1 open vuln after valid complete sync, got %d", len(openAfterClean))
	}
	got := openAfterClean[0]
	wantID := fmt.Sprintf("cap-node:%s:%s@%s", got.CVE, got.Pkg, got.Version)
	if got.ID != wantID {
		t.Fatalf("ID = %q, want deterministic sanitized ID %q", got.ID, wantID)
	}
	if got.NodeID != "cap-node" || got.Status != core.VulnStatusOpen {
		t.Fatalf("unexpected NodeID/Status: %q / %q", got.NodeID, got.Status)
	}
	checks := []struct {
		name string
		val  string
		max  int
		sl   bool
	}{
		{"CVE", got.CVE, maxVulnCVEBytes, true},
		{"Pkg", got.Pkg, maxVulnPkgBytes, true},
		{"Version", got.Version, maxVulnVersionBytes, true},
		{"PatchVersion", got.PatchVersion, maxVulnPatchVersionBytes, true},
		{"Ecosystem", got.Ecosystem, maxVulnEcosystemBytes, true},
		{"Service", got.Service, maxVulnServiceBytes, true},
		{"Summary", got.Summary, maxVulnSummaryBytes, false},
	}
	for _, c := range checks {
		if len(c.val) > c.max {
			t.Errorf("%s len = %d > max %d", c.name, len(c.val), c.max)
		}
		if !utf8.ValidString(c.val) {
			t.Errorf("%s is not valid UTF-8 after truncation", c.name)
		}
		if strings.ContainsRune(c.val, 0) {
			t.Errorf("%s still contains NUL byte", c.name)
		}
		if c.sl && strings.ContainsAny(c.val, "\r\n") {
			t.Errorf("%s still contains CR/LF: %q", c.name, c.val)
		}
	}

	// 3. Multi-chunk payload exceeding maxVulnBatchIDs across 2 chunks (3000 + 2500 = 5500):
	//    total persisted findings across chunks must be capped at 5000 (3000 + 2000),
	//    complete=false on both calls, AND previous open vuln stays open.
	chunk0 := make([]core.VulnFinding, 3000)
	for i := range chunk0 {
		chunk0[i] = core.VulnFinding{CVE: fmt.Sprintf("CVE-MC0-%05d", i), Pkg: "mc", Version: "1"}
	}
	chunk1 := make([]core.VulnFinding, 2500)
	for i := range chunk1 {
		chunk1[i] = core.VulnFinding{CVE: fmt.Sprintf("CVE-MC1-%05d", i), Pkg: "mc", Version: "1"}
	}
	sendTelemetry(TelemetryPayload{
		Vulns:          chunk0,
		VulnChunkIndex: 0,
		VulnChunkCount: 2,
		VulnsComplete:  false,
	})
	sendTelemetry(TelemetryPayload{
		Vulns:          chunk1,
		VulnChunkIndex: 1,
		VulnChunkCount: 2,
		VulnsComplete:  true,
	})
	select {
	case <-syncedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for multi-chunk overflow sync")
	}

	multiCalls := st.drainCalls()
	totalPersisted := 0
	for _, c := range multiCalls {
		if c.complete {
			t.Fatalf("expected complete=false on multi-chunk overflow, got calls=%+v", multiCalls)
		}
		totalPersisted += c.count
	}
	if totalPersisted != maxVulnBatchIDs {
		t.Fatalf("total persisted across overflowing multi-chunk = %d, want %d (calls=%+v)", totalPersisted, maxVulnBatchIDs, multiCalls)
	}
	if _, err := st.GetVuln(ctx, "cap-node:CVE-MC1-01999:mc@1"); err != nil {
		t.Fatalf("expected 5000th multi-chunk vuln persisted, err=%v", err)
	}
	if _, err := st.GetVuln(ctx, "cap-node:CVE-MC1-02000:mc@1"); err == nil {
		t.Fatalf("expected 5001st multi-chunk vuln dropped")
	}
	if v, err := st.GetVuln(ctx, got.ID); err != nil || v.Status != core.VulnStatusOpen {
		t.Fatalf("existing open vuln was reconciled away despite multi-chunk cap overflow: %+v err=%v", v, err)
	}
}
