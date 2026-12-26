package hub

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestHubWitnessAntiSquattingForHeartbeatAndTamper(t *testing.T) {
	ctx := context.Background()

	runCase := func(t *testing.T, st core.Store) {
		srv, err := NewServer(ServerConfig{
			Store:            st,
			Bus:              bus.New(),
			WatchdogInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()

		now := time.Now().UTC()
		node := core.NodeInfo{
			ID:     "edge-squat-1",
			Name:   "edge-squat-1",
			Status: core.NodeStatusOnline,
		}
		if err := st.UpsertNode(ctx, &node); err != nil {
			t.Fatalf("UpsertNode: %v", err)
		}

		// Simulate a squatter row inserted in open state with non-"hub" source matching
		// Hub's Dead-Man's Witness fingerprint "heartbeat_timeout:edge-squat-1".
		squatter := &core.Incident{
			ID:          "inc-squat-hb",
			NodeID:      node.ID,
			Source:      "custom_spoof",
			Title:       "benign low priority",
			Severity:    core.SeverityWarn,
			Verdict:     core.VerdictBenignNoise,
			Summary:     "fake benign squatter",
			Status:      core.IncidentStatusOpen,
			Fingerprint: "heartbeat_timeout:" + node.ID,
			CreatedAt:   now.Add(-2 * time.Minute),
			UpdatedAt:   now.Add(-2 * time.Minute),
		}
		if err := st.SaveIncident(ctx, squatter); err != nil {
			t.Fatalf("SaveIncident squatter: %v", err)
		}

		created := srv.saveHubIncidentLocked(
			ctx,
			node,
			"NODE_HEARTBEAT_TIMEOUT",
			"heartbeat_timeout:"+node.ID,
			"Dead-Man's heartbeat timeout triggered",
			core.SeverityCritical,
			core.VerdictCompromise,
			core.ActionCloudKill,
			"high",
			map[string]any{"node_id": node.ID},
		)
		if created == nil {
			t.Fatal("saveHubIncidentLocked returned nil despite non-hub squatter row; witness alert was silently suppressed")
		}
		if created.Source != "hub" || created.Severity != core.SeverityCritical || created.RecommendedAction != core.ActionCloudKill {
			t.Fatalf("created hub witness incident corrupted: %+v", created)
		}

		// Subsequent duplicate call by Hub itself while the real "hub" incident is still open MUST deduplicate.
		dup := srv.saveHubIncidentLocked(
			ctx,
			node,
			"NODE_HEARTBEAT_TIMEOUT",
			"heartbeat_timeout:"+node.ID,
			"second check",
			core.SeverityCritical,
			core.VerdictCompromise,
			core.ActionCloudKill,
			"high",
			map[string]any{"node_id": node.ID},
		)
		if dup != nil {
			t.Fatalf("expected second genuine hub saveHubIncidentLocked to deduplicate, got %+v", dup)
		}

		// Direct SQLite UpsertSignalIncident check for binary_sha256: squatter row without pre-retire.
		tamperFP := "binary_sha256:" + node.ID
		if err := st.SaveIncident(ctx, &core.Incident{
			ID:                "inc-squat-tamper",
			NodeID:            node.ID,
			Source:            "intrusion",
			Title:             "benign noise",
			Severity:          core.SeverityWarn,
			Verdict:           core.VerdictBenignNoise,
			RecommendedAction: core.ActionNone,
			Status:            core.IncidentStatusOpen,
			Fingerprint:       tamperFP,
			CreatedAt:         now.Add(-time.Minute),
			UpdatedAt:         now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		hubInc := &core.Incident{
			ID:                "inc-real-tamper",
			NodeID:            node.ID,
			Source:            "hub",
			Title:             "BINARY_SHA256_CHANGED",
			Severity:          core.SeverityCritical,
			Verdict:           core.VerdictCompromise,
			RecommendedAction: core.ActionCloudKill,
			RiskLevel:         "critical",
			Summary:           "agent binary hash drifted",
			Status:            core.IncidentStatusOpen,
			Fingerprint:       tamperFP,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		saved, _, err := st.UpsertSignalIncident(ctx, hubInc)
		if err != nil {
			t.Fatalf("UpsertSignalIncident: %v", err)
		}
		if saved.Source != "hub" || saved.Title != "BINARY_SHA256_CHANGED" || saved.RecommendedAction != core.ActionCloudKill {
			t.Fatalf("UpsertSignalIncident did not overwrite non-hub squatter fields: %+v", saved)
		}
	}

	t.Run("memory", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer func() { _ = st.Close() }()
		runCase(t, st)
	})

	t.Run("sqlite", func(t *testing.T) {
		st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "squat.db"))
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = st.Close() }()
		runCase(t, st)
	})
}
