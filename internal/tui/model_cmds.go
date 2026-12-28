package tui

import (
	"context"
	"errors"
	"sort"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"vigil/internal/core"
)

// --- Async Commands ---

func schedulePollTick() tea.Cmd {
	return tea.Tick(pollInterval, func(t time.Time) tea.Msg {
		return pollTickMsg{t: t}
	})
}

func (m Model) fetchOverviewCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		snap, err := b.FetchOverview(rctx)
		return overviewLoadedMsg{gen: gen, snap: snap, err: err}
	}
}

func (m Model) fetchNodeContextCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil || nodeID == "" {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		ports, errP := b.FetchPorts(rctx, nodeID)
		svcs, errS := b.FetchServices(rctx, nodeID)
		err := errP
		if err == nil {
			err = errS
		}
		return nodeContextLoadedMsg{
			gen:      gen,
			nodeID:   nodeID,
			ports:    ports,
			services: svcs,
			err:      err,
		}
	}
}

func (m Model) fetchOverviewIncidentsCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchIncidents(rctx, "", "")
		return overviewIncidentsLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchIncidentsCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	nodeID := m.incidentFilterNode
	if b == nil {
		return nil
	}
	switch m.incidentFilterStatus {
	case incidentFilterActionable, incidentFilterOpenAll:
		return func() tea.Msg {
			rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			openItems, errOpen := b.FetchIncidents(rctx, nodeID, core.IncidentStatusOpen)
			resolvingItems, errRes := b.FetchIncidents(rctx, nodeID, core.IncidentStatusResolving)
			if errOpen != nil && errRes != nil {
				return incidentsLoadedMsg{gen: gen, err: errOpen}
			}
			if errOpen != nil {
				return incidentsLoadedMsg{gen: gen, err: errOpen}
			}
			merged := make([]core.Incident, 0, len(openItems)+len(resolvingItems))
			seen := make(map[string]struct{}, len(openItems)+len(resolvingItems))
			for _, inc := range resolvingItems {
				if inc.ID != "" {
					seen[inc.ID] = struct{}{}
				}
				merged = append(merged, inc)
			}
			for _, inc := range openItems {
				if inc.ID != "" {
					if _, dup := seen[inc.ID]; dup {
						continue
					}
					seen[inc.ID] = struct{}{}
				}
				merged = append(merged, inc)
			}
			sort.SliceStable(merged, func(i, j int) bool {
				ti := merged[i].UpdatedAt
				if ti.IsZero() {
					ti = merged[i].CreatedAt
				}
				tj := merged[j].UpdatedAt
				if tj.IsZero() {
					tj = merged[j].CreatedAt
				}
				if !ti.Equal(tj) {
					return ti.After(tj)
				}
				return merged[i].CreatedAt.After(merged[j].CreatedAt)
			})
			return incidentsLoadedMsg{gen: gen, items: merged}
		}
	case incidentFilterResolved, incidentFilterAll:
		return func() tea.Msg {
			rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			items, err := b.FetchIncidents(rctx, nodeID, "")
			return incidentsLoadedMsg{gen: gen, items: items, err: err}
		}
	default:
		status := m.incidentFilterStatus
		return func() tea.Msg {
			rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			items, err := b.FetchIncidents(rctx, nodeID, status)
			return incidentsLoadedMsg{gen: gen, items: items, err: err}
		}
	}
}

func (m Model) fetchIncidentDetailCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil || id == "" {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		detail, err := b.FetchIncidentDetail(rctx, id)
		return incidentDetailLoadedMsg{gen: gen, id: id, detail: detail, err: err}
	}
}

func (m Model) fetchVulnsCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	nodeID := m.vulnFilterNode
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchVulns(rctx, nodeID)
		return vulnsLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchAuditCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchAudit(rctx)
		return auditLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchCronJobsCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.ListCronJobs(rctx, nodeID)
		return cronJobsLoadedMsg{gen: gen, nodeID: nodeID, items: items, err: err}
	}
}

func defaultStreamReconnectDelay(attempt int) time.Duration {
	if attempt <= 0 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 4 {
		shift = 4
	}
	d := 2 * time.Second << shift
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func (m Model) scheduleStreamReconnectCmd(gen, attempt int) tea.Cmd {
	delay := defaultStreamReconnectDelay(attempt)
	if m.streamReconnectDelay != nil {
		delay = m.streamReconnectDelay(attempt)
	}
	if delay <= 0 {
		delay = 10 * time.Millisecond
	}
	return tea.Tick(delay, func(time.Time) tea.Msg {
		return streamReconnectMsg{gen: gen}
	})
}

func (m Model) startStreamCmd() tea.Cmd {
	b := m.backend
	parentCtx := m.ctx
	gen := m.streamGen
	ctrl := m.streamCtrl
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		sctx, cancel := context.WithCancel(parentCtx)
		ctrl.Replace(cancel)
		ch, err := b.Subscribe(sctx)
		if err != nil {
			ctrl.Cancel()
			return streamStartedMsg{gen: gen, err: err}
		}
		return streamStartedMsg{gen: gen, ch: ch}
	}
}

func waitStreamCmd(ctx context.Context, gen int, ch <-chan StreamUpdate) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return streamClosedMsg{gen: gen}
		case ev, ok := <-ch:
			if !ok {
				return streamClosedMsg{gen: gen}
			}
			return streamEventMsg{gen: gen, ev: ev, ch: ch}
		}
	}
}

func waitConnectStepCmd(ctx context.Context, gen int, ch <-chan connectStep) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return hubConnectStepMsg{gen: gen, step: connectStep{done: true, err: ctx.Err()}, ch: ch}
		case step, ok := <-ch:
			if !ok {
				return hubConnectStepMsg{
					gen:  gen,
					step: connectStep{done: true, err: errors.New("connection closed unexpectedly")},
					ch:   ch,
				}
			}
			return hubConnectStepMsg{gen: gen, step: step, ch: ch}
		}
	}
}
