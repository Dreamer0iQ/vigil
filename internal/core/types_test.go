package core

import "testing"

func TestPruneStatsTotal(t *testing.T) {
	stats := PruneStats{
		Metrics:           12,
		AgentSteps:        3,
		LLMUsage:          4,
		ResolvedIncidents: 5,
		ExpiredTrustRules: 2,
	}
	if got := stats.Total(); got != 26 {
		t.Fatalf("PruneStats.Total() = %d, want 26", got)
	}
	if got := (PruneStats{}).Total(); got != 0 {
		t.Fatalf("zero PruneStats.Total() = %d, want 0", got)
	}
}
