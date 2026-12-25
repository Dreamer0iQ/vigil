//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/store"
)

func TestNodesUnquarantineLiveHTTPAndOfflineSQLiteFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("live_http_with_auth_and_ephemeral_token", func(t *testing.T) {
		var (
			gotPath   string
			gotMethod string
			gotAuth   string
			nextCode  = http.StatusOK
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotMethod = r.Method
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			if nextCode != http.StatusOK {
				w.WriteHeader(nextCode)
				_, _ = w.Write([]byte(`{"error":"node not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      true,
				"node_id": "msk-node-1",
				"status":  core.NodeStatusOffline,
			})
		}))
		defer srv.Close()

		tmp := t.TempDir()
		dataDir := filepath.Join(tmp, "data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(tmp, "hub.yaml")
		cfg := config.DefaultConfig()
		cfg.Role = core.RoleHub
		cfg.DataDir = dataDir
		cfg.Web.Listen = srv.Listener.Addr().String()
		cfg.Web.AuthToken = "cfg-web-token-123"
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}

		// 1. Live HTTP with web.auth_token.
		out, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-node-1"})
		})
		if err != nil {
			t.Fatalf("vigil nodes unquarantine live HTTP failed: %v\n%s", err, out)
		}
		if gotMethod != http.MethodPost || gotPath != "/api/nodes/msk-node-1/unquarantine" {
			t.Fatalf("unexpected HTTP call: %s %s", gotMethod, gotPath)
		}
		if gotAuth != "Bearer cfg-web-token-123" {
			t.Fatalf("Authorization = %q, want Bearer cfg-web-token-123", gotAuth)
		}
		if !strings.Contains(out, "msk-node-1") || !strings.Contains(out, "unquarantined") || !strings.Contains(out, "offline") {
			t.Fatalf("unexpected CLI output:\n%s", out)
		}

		// 2. Live HTTP falling back to <DataDir>/ephemeral_web_token when web.auth_token is empty.
		cfg.Web.AuthToken = ""
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "ephemeral_web_token"), []byte("eph-unq-tok-789\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gotAuth = ""
		if _, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-node-1"})
		}); err != nil {
			t.Fatalf("vigil nodes unquarantine with ephemeral token failed: %v", err)
		}
		if gotAuth != "Bearer eph-unq-tok-789" {
			t.Fatalf("Authorization = %q, want Bearer eph-unq-tok-789", gotAuth)
		}

		// 3. HTTP 404 returns error directly without silently succeeding.
		nextCode = http.StatusNotFound
		if _, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "unknown-node"})
		}); err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("expected 404 error from live hub API, got: %v", err)
		}
	})

	t.Run("offline_sqlite_fallback", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "hub.db")
		cfgPath := filepath.Join(tmp, "hub.yaml")

		cfg := config.DefaultConfig()
		cfg.Role = core.RoleHub
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.Database.Driver = "sqlite"
		cfg.Database.Path = dbPath
		cfg.Web.Listen = "127.0.0.1:1" // unreachable -> forces direct DB fallback
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}

		st, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		now := time.Now().UTC()
		if err := st.UpsertNode(ctx, &core.NodeInfo{
			ID:        "msk-node-1",
			Name:      "msk-node-1",
			Status:    core.NodeStatusTampered,
			LastSeq:   8291,
			UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		incs := []core.Incident{
			{ID: "i-log", NodeID: "msk-node-1", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-bin", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "binary_sha256:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-bin2", NodeID: "msk-node-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusResolving, Fingerprint: "binary_sha256_changed:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-id", NodeID: "msk-node-1", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "node_identity_tampered:msk-node-1", CreatedAt: now, UpdatedAt: now},
			{ID: "i-disk", NodeID: "msk-node-1", Source: "survival", Title: "Disk warning", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
		}
		for i := range incs {
			inc := incs[i]
			if err := st.SaveIncident(ctx, &inc); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()

		out, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-node-1"})
		})
		if err != nil {
			t.Fatalf("offline nodes unquarantine failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "unquarantined in SQLite") || !strings.Contains(out, "status=offline") || !strings.Contains(out, "resolved 4 tamper incident(s)") {
			t.Fatalf("unexpected offline unquarantine output:\n%s", out)
		}

		// Verify SQLite state directly.
		st2, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen SQLite: %v", err)
		}
		defer func() { _ = st2.Close() }()

		node, err := st2.GetNode(ctx, "msk-node-1")
		if err != nil {
			t.Fatalf("GetNode: %v", err)
		}
		if node.Status != core.NodeStatusOffline {
			t.Fatalf("node status = %q, want %q", node.Status, core.NodeStatusOffline)
		}
		for _, id := range []string{"i-log", "i-bin", "i-bin2", "i-id"} {
			inc, err := st2.GetIncident(ctx, id)
			if err != nil {
				t.Fatalf("GetIncident(%s): %v", id, err)
			}
			if inc.Status != core.IncidentStatusResolved {
				t.Fatalf("tamper incident %s status = %q, want resolved", id, inc.Status)
			}
		}
		diskInc, err := st2.GetIncident(ctx, "i-disk")
		if err != nil {
			t.Fatalf("GetIncident(i-disk): %v", err)
		}
		if diskInc.Status != core.IncidentStatusOpen {
			t.Fatalf("unrelated disk incident status = %q, want open", diskInc.Status)
		}

		// Unknown node fails cleanly in offline store fallback.
		if _, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "ghost-node"})
		}); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("expected not found error for unknown node, got: %v", err)
		}
	})

	t.Run("help_validation_and_role_guard", func(t *testing.T) {
		tmp := t.TempDir()
		nodeCfgPath := filepath.Join(tmp, "node.yaml")
		nodeCfg := config.DefaultConfig()
		nodeCfg.Role = core.RoleNode
		if err := nodeCfg.Save(nodeCfgPath); err != nil {
			t.Fatal(err)
		}

		helpOut, err := captureStdout(t, func() error {
			return run([]string{"-c", nodeCfgPath, "nodes", "unquarantine", "--help"})
		})
		if err != nil || !strings.Contains(helpOut, "Usage: vigil nodes unquarantine") {
			t.Fatalf("nodes unquarantine --help = (%q, %v)", helpOut, err)
		}

		nodesHelpOut, err := captureStdout(t, func() error {
			return run([]string{"-c", nodeCfgPath, "nodes", "--help"})
		})
		if err != nil || !strings.Contains(nodesHelpOut, "unquarantine <node-id>") {
			t.Fatalf("nodes --help missing unquarantine: (%q, %v)", nodesHelpOut, err)
		}

		for _, bad := range [][]string{
			{"-c", nodeCfgPath, "nodes", "unquarantine"},
			{"-c", nodeCfgPath, "nodes", "unquarantine", "--bogus"},
			{"-c", nodeCfgPath, "nodes", "unquarantine", "n1", "extra"},
			{"-c", nodeCfgPath, "nodes", "unquarantine", "n1"}, // role=node rejected
		} {
			if _, err := captureStdout(t, func() error { return run(bad) }); err == nil {
				t.Fatalf("expected error for %v, got nil", bad)
			}
		}
	})

	t.Run("offline_sqlite_fallback_resolves_muted_and_ignored_tamper_incidents", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "hub-muted.db")
		cfgPath := filepath.Join(tmp, "hub.yaml")

		cfg := config.DefaultConfig()
		cfg.Role = core.RoleHub
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.Database.Driver = "sqlite"
		cfg.Database.Path = dbPath
		cfg.Web.Listen = "127.0.0.1:1" // unreachable -> forces direct DB fallback
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatal(err)
		}

		st, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		now := time.Now().UTC()
		if err := st.UpsertNode(ctx, &core.NodeInfo{
			ID:        "msk-muted-1",
			Name:      "msk-muted-1",
			Status:    core.NodeStatusTampered,
			LastSeq:   9001,
			UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		incs := []core.Incident{
			{ID: "im-log", NodeID: "msk-muted-1", Source: "hub", Title: "CRITICAL: LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "log_tampering:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-bin", NodeID: "msk-muted-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "binary_sha256:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-bin2", NodeID: "msk-muted-1", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "binary_sha256_changed:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-id", NodeID: "msk-muted-1", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "node_identity_tampered:msk-muted-1", CreatedAt: now, UpdatedAt: now},
			{ID: "im-disk", NodeID: "msk-muted-1", Source: "survival", Title: "Muted disk alert", Severity: core.SeverityWarn, Status: core.IncidentStatusMuted, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
		}
		for i := range incs {
			inc := incs[i]
			if err := st.SaveIncident(ctx, &inc); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()

		out, err := captureStdout(t, func() error {
			return run([]string{"-c", cfgPath, "nodes", "unquarantine", "msk-muted-1"})
		})
		if err != nil {
			t.Fatalf("offline nodes unquarantine failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "status=offline") || !strings.Contains(out, "resolved 4 tamper incident(s)") {
			t.Fatalf("unexpected offline unquarantine output:\n%s", out)
		}

		st2, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen SQLite: %v", err)
		}
		defer func() { _ = st2.Close() }()

		for _, id := range []string{"im-log", "im-bin", "im-bin2", "im-id"} {
			inc, err := st2.GetIncident(ctx, id)
			if err != nil {
				t.Fatalf("GetIncident(%s): %v", id, err)
			}
			if inc.Status != core.IncidentStatusResolved {
				t.Fatalf("muted/ignored tamper incident %s status = %q, want resolved", id, inc.Status)
			}
		}
		diskInc, err := st2.GetIncident(ctx, "im-disk")
		if err != nil {
			t.Fatalf("GetIncident(im-disk): %v", err)
		}
		if diskInc.Status != core.IncidentStatusMuted {
			t.Fatalf("unrelated muted disk incident status = %q, want muted", diskInc.Status)
		}
	})
}

// computeLegacyNanoEventHash emulates pre-v0.4.0 signing where nanosecond timestamps
// were hashed directly (before PostgreSQL TIMESTAMPTZ truncated sub-microsecond digits).
func computeLegacyNanoEventHash(prevHash string, seq uint64, nodeID, eventType, payloadJSON string, ts time.Time) string {
	if prevHash == "" {
		prevHash = hub.GenesisHash
	}
	tsStr := ts.UTC().Format(time.RFC3339Nano)
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s|%d|%d:%s|%d:%s|%d:%s|%d:%s",
		len(prevHash), prevHash,
		seq,
		len(nodeID), nodeID,
		len(eventType), eventType,
		len(payloadJSON), payloadJSON,
		len(tsStr), tsStr,
	)
	return hex.EncodeToString(h.Sum(nil))
}

func TestChainVerifySinceSeqLegacyMismatchAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "chain-since.db")
	cfgPath := filepath.Join(tmp, "hub.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	nodeID := "pg-legacy-node"
	if err := st.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID, hub.EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

	// Seq 1 & 2: pre-v0.4.0 legacy rows hashed with non-zero nanoseconds, stored with
	// microsecond-truncated timestamps (simulating PostgreSQL TIMESTAMPTZ round-trip).
	prevHash := hub.GenesisHash
	for seq := int64(1); seq <= 2; seq++ {
		nanoTS := baseTime.Add(time.Duration(seq)*time.Second + 123456789*time.Nanosecond)
		payload := fmt.Sprintf(`{"legacy":true,"seq":%d}`, seq)
		legacyHash := computeLegacyNanoEventHash(prevHash, uint64(seq), nodeID, "signal", payload, nanoTS)
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(legacyHash)))
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   "signal",
			PrevHash:    prevHash,
			Hash:        legacyHash,
			Signature:   sig,
			PayloadJSON: payload,
			TS:          nanoTS.Truncate(time.Microsecond), // Postgres truncates nanoseconds!
		}
		if err := st.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent legacy seq %d: %v", seq, err)
		}
		prevHash = ev.Hash
	}

	// Seq 3..5: valid post-v0.4.0 events chaining cleanly from seq 2's stored hash.
	for seq := int64(3); seq <= 5; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   "signal",
			PrevHash:    prevHash,
			PayloadJSON: fmt.Sprintf(`{"v":"0.4.1","seq":%d}`, seq),
			TS:          baseTime.Add(time.Duration(seq) * time.Second).Truncate(time.Microsecond),
		}
		if err := hub.SignEvent(priv, &ev); err != nil {
			t.Fatalf("SignEvent seq %d: %v", seq, err)
		}
		if err := st.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent seq %d: %v", seq, err)
		}
		prevHash = ev.Hash
	}
	_ = st.Close()

	// 1. Default chain verify fails on seq 1 hash mismatch AND prints concise --since-seq hint.
	_, err = captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", nodeID})
	})
	if err == nil {
		t.Fatalf("expected default chain verify to fail on legacy seq 1 mismatch")
	}
	if !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash mismatch error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "--since-seq 3") {
		t.Fatalf("expected --since-seq 3 hint on legacy mismatch error, got: %v", err)
	}

	// 2. --since-seq 3 (and --since-seq=3) verifies the valid post-v0.4.0 tail (seq 3..5).
	for _, flagArgs := range [][]string{
		{"verify", nodeID, "--since-seq", "3"},
		{"verify", "--since-seq=3", nodeID},
	} {
		out, err := captureStdout(t, func() error {
			return runChain(cfgPath, flagArgs)
		})
		if err != nil {
			t.Fatalf("chain verify %v failed: %v\n%s", flagArgs, err, out)
		}
		if !strings.Contains(out, "verified 3 signed event(s)") || !strings.Contains(out, "seq 3..5") {
			t.Fatalf("unexpected output for %v:\n%s", flagArgs, out)
		}
	}

	// 3. Help and invalid --since-seq flags.
	helpOut, err := captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", "--help"})
	})
	if err != nil || !strings.Contains(helpOut, "--since-seq") {
		t.Fatalf("chain verify --help missing --since-seq: (%q, %v)", helpOut, err)
	}
	for _, bad := range [][]string{
		{"verify", nodeID, "--since-seq"},
		{"verify", nodeID, "--since-seq", "-1"},
		{"verify", nodeID, "--since-seq", "notanint"},
		{"verify", nodeID, "--since-seq=-5"},
	} {
		if _, err := captureStdout(t, func() error { return runChain(cfgPath, bad) }); err == nil {
			t.Fatalf("expected error for invalid args %v, got nil", bad)
		}
	}

	// 4. Appending a tampered payload event in the tail (seq 6) MUST BE REJECTED by --since-seq 3!
	st2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	tampered := core.SignedEvent{
		Seq:         6,
		NodeID:      nodeID,
		EventType:   "signal",
		PrevHash:    prevHash,
		PayloadJSON: `{"v":"0.4.1","seq":6}`,
		TS:          baseTime.Add(6 * time.Second).Truncate(time.Microsecond),
	}
	if err := hub.SignEvent(priv, &tampered); err != nil {
		t.Fatalf("SignEvent seq 6: %v", err)
	}
	tampered.PayloadJSON = `{"tampered":true}` // mutated after signing
	if err := st2.AppendSignedEvent(ctx, &tampered); err != nil {
		t.Fatalf("AppendSignedEvent tampered seq 6: %v", err)
	}

	// 5. Also verify forged Ed25519 signature in the tail is rejected by --since-seq 3.
	_, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogueNode := "pg-rogue-tail"
	if err := st2.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+rogueNode, hub.EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}
	rPrev := hub.GenesisHash
	for seq := int64(1); seq <= 4; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      rogueNode,
			EventType:   "signal",
			PrevHash:    rPrev,
			PayloadJSON: fmt.Sprintf(`{"seq":%d}`, seq),
			TS:          baseTime.Add(time.Duration(seq) * time.Second).Truncate(time.Microsecond),
		}
		signer := priv
		if seq == 4 {
			signer = roguePriv
		}
		if err := hub.SignEvent(signer, &ev); err != nil {
			t.Fatalf("SignEvent rogue seq %d: %v", seq, err)
		}
		if err := st2.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent rogue seq %d: %v", seq, err)
		}
		rPrev = ev.Hash
	}
	_ = st2.Close()

	_, err = captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", nodeID, "--since-seq", "3"})
	})
	if err == nil {
		t.Fatalf("expected --since-seq 3 to REJECT tampered tail at seq 6, got nil")
	}
	if !strings.Contains(err.Error(), "hash mismatch at seq 6") {
		t.Fatalf("expected hash mismatch at seq 6, got: %v", err)
	}
	if strings.Contains(err.Error(), "re-run with --since-seq") {
		t.Fatalf("should not append legacy --since-seq hint when --since-seq > 1 already specified: %v", err)
	}

	_, err = captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", rogueNode, "--since-seq", "3"})
	})
	if err == nil {
		t.Fatalf("expected --since-seq 3 to REJECT rogue signature at seq 4, got nil")
	}
	if !strings.Contains(err.Error(), "invalid ed25519 signature at seq 4") {
		t.Fatalf("expected invalid ed25519 signature at seq 4, got: %v", err)
	}
}
