package core

import "testing"

func TestPruneStatsTotal(t *testing.T) {
	stats := PruneStats{
		Metrics:           12,
		AgentSteps:        3,
		LLMUsage:          4,
		ResolvedIncidents: 5,
	}
	if got := stats.Total(); got != 24 {
		t.Fatalf("PruneStats.Total() = %d, want 24", got)
	}
	if got := (PruneStats{}).Total(); got != 0 {
		t.Fatalf("zero PruneStats.Total() = %d, want 0", got)
	}
}
