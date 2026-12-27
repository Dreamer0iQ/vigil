package app

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
)

func resolveRecoveredIncident(
	ctx context.Context,
	st core.Store,
	bus core.EventBus,
	mgr *collector.Manager,
	inc core.Incident,
	note string,
) bool {
	if st == nil || strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	now := time.Now().UTC()
	summary := strings.TrimSpace(inc.Summary)
	if summary == "" {
		summary = note
	} else if !strings.Contains(summary, note) {
		summary += " " + note
	}

	if atomicStore, ok := st.(core.IncidentAtomicStore); ok {
		claimed, err := atomicStore.ClaimIncidentForResolve(ctx, inc.ID)
		if err != nil || !claimed {
			return false
		}
		if casStore, ok := st.(core.IncidentTriageCASStore); ok {
			_, _ = casStore.SaveResolvingSummary(ctx, inc.ID, summary, now)
		} else {
			cp := inc
			cp.Summary = summary
			cp.Status = core.IncidentStatusResolving
			cp.UpdatedAt = now
			_ = st.SaveIncident(ctx, &cp)
		}
		if err := st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved); err != nil {
			_ = st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusOpen)
			return false
		}
	} else {
		inc.Summary = summary
		inc.Status = core.IncidentStatusResolved
		inc.UpdatedAt = now
		if err := st.SaveIncident(ctx, &inc); err != nil {
			return false
		}
		_ = st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved)
	}

	inc.Summary = summary
	inc.Status = core.IncidentStatusResolved
	inc.UpdatedAt = now
	if mgr != nil && inc.Fingerprint != "" {
		mgr.ClearFingerprint(inc.Fingerprint)
	}
	if bus != nil {
		bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    inc,
			TS:         now,
		})
	}
	slog.Info("auto-resolved recovered incident", "incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint)
	return true
}

// reconcileRecoveredServices marks open service_down incidents for nodeID as resolved
// once the corresponding systemd unit is active or Docker container is active, healthy,
// and running. Security findings such as docker_risk:* are never auto-resolved here.
func reconcileRecoveredServices(
	ctx context.Context,
	st core.Store,
	bus core.EventBus,
	mgr *collector.Manager,
	nodeID string,
	services []core.ServiceStatus,
) int {
	nodeID = strings.TrimSpace(nodeID)
	if st == nil || nodeID == "" || len(services) == 0 {
		return 0
	}
	healthy := make(map[string]bool, len(services))
	for _, s := range services {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			continue
		}
		var ok bool
		switch s.Kind {
		case core.ServiceKindSystemd:
			ok = strings.EqualFold(strings.TrimSpace(s.State), "active")
		case core.ServiceKindDocker:
			ok = s.Active && s.Healthy && strings.EqualFold(strings.TrimSpace(s.State), "running")
		}
		if ok {
			healthy[strings.ToLower(string(s.Kind))+":"+name] = true
		}
	}
	if len(healthy) == 0 {
		return 0
	}

	open, err := st.ListIncidents(ctx, core.IncidentFilter{
		NodeID: nodeID,
		Status: core.IncidentStatusOpen,
		Source: "services",
		Limit:  200,
	})
	if err != nil || len(open) == 0 {
		return 0
	}

	pfx := "service_down:" + nodeID + ":"
	resolved := 0
	for _, inc := range open {
		if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
			continue
		}
		if !strings.HasPrefix(inc.Fingerprint, pfx) {
			continue
		}
		rest := strings.TrimPrefix(inc.Fingerprint, pfx)
		kind, name, ok := strings.Cut(rest, ":")
		if !ok || kind == "" || name == "" {
			continue
		}
		if healthy[strings.ToLower(kind)+":"+name] {
			if resolveRecoveredIncident(ctx, st, bus, mgr, inc, "[auto-resolved: service recovered]") {
				resolved++
			}
		}
	}
	return resolved
}

func isSurvivalMetricRecovered(nodeID, fp string, m core.SurvivalMetrics) bool {
	pfx := "survival:" + nodeID
	if fp == pfx {
		return m.Status == core.SurvivalOK
	}
	if !strings.HasPrefix(fp, pfx+":") {
		return false
	}
	res := strings.TrimPrefix(fp, pfx+":")
	switch {
	case res == "oom" || strings.HasPrefix(res, "oom:"):
		return false
	case res == "cpu":
		return m.CPUPct < 70 &&
			m.PSI.CPU.SomeAvg10 < 10 &&
			m.StealPct < 15 &&
			(m.NProc <= 0 || m.Load1 < float64(m.NProc)*1.5)
	case res == "mem":
		if m.MemTotalBytes == 0 {
			return false
		}
		memTotalMB := float64(m.MemTotalBytes) / (1024 * 1024)
		memAvailMB := float64(m.MemAvailBytes) / (1024 * 1024)
		memAvailPct := float64(m.MemAvailBytes) * 100.0 / float64(m.MemTotalBytes)
		return memAvailPct >= 20 &&
			m.PSI.Mem.SomeAvg10 < 5 &&
			(memTotalMB <= 512 || memAvailMB >= 256)
	case res == "io":
		return m.IOWaitPct < 15 &&
			m.PSI.IO.FullAvg60 < 5 &&
			m.PSI.IO.SomeAvg60 < 10
	case strings.HasPrefix(res, "disk:"):
		mp := strings.TrimPrefix(res, "disk:")
		return mp == "/" && m.DiskTotalBytes > 0 && m.DiskPct < 80
	case res == "inodes":
		return m.InodesTotal > 0 && m.InodesPct < 80
	case res == "conntrack":
		return m.ConntrackMax > 0 && float64(m.ConntrackCount)*100.0/float64(m.ConntrackMax) < 70
	case res == "filenr":
		return m.FileMax > 0 && float64(m.FileNR)*100.0/float64(m.FileMax) < 70
	default:
		return false
	}
}

// reconcileRecoveredSurvival marks open non-OOM survival incidents as resolved once the
// host metrics clearly return below hysteresis recovery thresholds.
func reconcileRecoveredSurvival(
	ctx context.Context,
	st core.Store,
	bus core.EventBus,
	mgr *collector.Manager,
	nodeID string,
	m core.SurvivalMetrics,
) int {
	nodeID = strings.TrimSpace(nodeID)
	if st == nil || nodeID == "" || m.Timestamp.IsZero() {
		return 0
	}
	open, err := st.ListIncidents(ctx, core.IncidentFilter{
		NodeID: nodeID,
		Status: core.IncidentStatusOpen,
		Source: "survival",
		Limit:  200,
	})
	if err != nil || len(open) == 0 {
		return 0
	}

	resolved := 0
	for _, inc := range open {
		if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
			continue
		}
		if isSurvivalMetricRecovered(nodeID, inc.Fingerprint, m) {
			if resolveRecoveredIncident(ctx, st, bus, mgr, inc, "[auto-resolved: metric returned to normal]") {
				resolved++
			}
		}
	}
	return resolved
}
