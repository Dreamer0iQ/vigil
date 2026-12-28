import { Edge, MarkerType, Node } from "@xyflow/react";
import {
  AggregatedOutcome,
  aggregateServiceOutcomes,
  classifyOutcome,
  EDGE_LABEL_HIDE_THRESHOLD,
  InspectorItem,
  MAX_QUIET_SERVICES_ALL,
  RawOutcome,
  ToneKey,
  TonePalette,
} from "./graphTypes";

export interface GraphLayoutResult {
  rfNodes: Node[];
  rfEdges: Edge[];
  quietSummaryCount: number;
}

export interface GraphThemeStyle {
  palette: TonePalette;
  focusStroke: string;
  labelBgFill: string;
  labelBgBorder: string;
  mutedLabelFill: string;
}

export function buildHubGraphElements(
  allNodes: any[],
  hub: any,
  inspected: InspectorItem | null,
  style: GraphThemeStyle,
  onInspect: (item: InspectorItem | null) => void,
  onSelectNode: (id: string | null) => void
): GraphLayoutResult {
  const outNodes: Node[] = [];
  const outEdges: Edge[] = [];
  const { palette, labelBgFill, mutedLabelFill } = style;

  const cardH = 88;
  const gapY = 24;
  const totalH = allNodes.length * cardH + Math.max(0, allNodes.length - 1) * gapY;
  const hubY = Math.max(0, Math.round((totalH - 170) / 2));
  const showLabelsByDefault = allNodes.length <= EDGE_LABEL_HIDE_THRESHOLD;

  outNodes.push({
    id: "hub-root",
    type: "hubNode",
    position: { x: 0, y: hubY },
    draggable: true,
    data: {
      name: hub.name,
      role: hub.role,
      dbEngine: hub.db_engine,
      model: hub.model || hub.provider_preset,
      lastMonitoredAt: hub.last_monitored_at,
      paused: hub.agent_paused,
      hasChildren: allNodes.length > 0,
      palette,
    },
  });

  allNodes.forEach((n, idx) => {
    const isTampered = n.status === "tampered";
    const isOffline = n.status === "offline";
    const isBad = isTampered || isOffline;
    const closedCount =
      (n.closed_incidents_count || 0) +
      (n.mitigated_actions_count || 0) +
      (n.quarantined_vulns_count || 0);
    const tone: ToneKey = isBad ? "crit" : closedCount > 0 ? "ok" : "muted";
    const col = palette[tone];
    const label = isTampered
      ? `KEY DRIFT · ${n.open_incidents_count || 0} open`
      : isOffline
      ? `OFFLINE · ${n.open_incidents_count || 0} open`
      : n.is_local
      ? `LOCAL · ${n.services_count || 0} svc`
      : `Ed25519 · ${closedCount} closed`;

    const selected = inspected?.kind === "node" && inspected.data.id === n.id;
    const showLabel = showLabelsByDefault || selected;

    outNodes.push({
      id: n.id,
      type: "childNode",
      position: { x: 420, y: idx * (cardH + gapY) },
      data: {
        node: n,
        selected,
        dimmed: false,
        palette,
        onActivate: () => {
          onInspect({ kind: "node", data: n });
          onSelectNode(n.id);
        },
      },
    });

    outEdges.push({
      id: `hub-${n.id}`,
      source: "hub-root",
      sourceHandle: "out",
      target: n.id,
      type: "default",
      animated: false,
      ...(showLabel
        ? {
            label,
            labelStyle: { fill: tone === "muted" ? mutedLabelFill : col },
            labelBgStyle: { fill: labelBgFill, stroke: col, strokeWidth: 0.8 },
            labelBgPadding: [6, 3] as [number, number],
            labelBgBorderRadius: 4,
          }
        : {}),
      style: {
        stroke: col,
        strokeWidth: selected || isBad ? 1.7 : 1.25,
        strokeDasharray: isBad ? "5 4" : undefined,
      },
      markerEnd: { type: MarkerType.ArrowClosed, color: col, width: 13, height: 13 },
    });
  });

  return { rfNodes: outNodes, rfEdges: outEdges, quietSummaryCount: 0 };
}

export function buildNodeGraphElements(
  nodeDetail: any,
  filter: string,
  inspected: InspectorItem | null,
  style: GraphThemeStyle,
  onInspect: (item: InspectorItem | null) => void
): GraphLayoutResult {
  if (!nodeDetail) return { rfNodes: [], rfEdges: [], quietSummaryCount: 0 };

  const outNodes: Node[] = [];
  const outEdges: Edge[] = [];
  const { palette, focusStroke, labelBgFill, labelBgBorder, mutedLabelFill } = style;

  const allServices: any[] = nodeDetail.services || [];
  const rawOutcomes: RawOutcome[] = [];

  if (filter !== "risks") {
    (nodeDetail.mitigations || []).forEach((m: any) => {
      rawOutcomes.push({
        id: m.id,
        kind: "mitigation",
        data: m,
        serviceId: m.service_id || "",
        cls: classifyOutcome("mitigation", m),
      });
    });
  }
  if (filter !== "closed") {
    (nodeDetail.open_risks || []).forEach((r: any) => {
      rawOutcomes.push({
        id: r.id,
        kind: "risk",
        data: r,
        serviceId: r.service_id || "",
        cls: classifyOutcome("risk", r),
      });
    });
  }

  const svcMap = new Map<string, any>();
  allServices.forEach((sv) => svcMap.set(sv.id, sv));

  const grouped = new Map<string, RawOutcome[]>();
  const unattached: RawOutcome[] = [];
  rawOutcomes.forEach((o) => {
    if (o.serviceId && o.serviceId !== "svc:__host__" && svcMap.has(o.serviceId)) {
      const list = grouped.get(o.serviceId) || [];
      list.push(o);
      grouped.set(o.serviceId, list);
    } else {
      unattached.push(o);
    }
  });

  interface ServiceBand {
    sv: any;
    outcomes: AggregatedOutcome[];
    rawRiskCount: number;
    rawClosedCount: number;
  }

  const attentionBands: ServiceBand[] = [];
  const quietServices: any[] = [];

  allServices.forEach((sv) => {
    const rawOuts = grouped.get(sv.id) || [];
    const aggregated = aggregateServiceOutcomes(sv.id, rawOuts);
    const rawRiskCount = rawOuts.filter((o) => o.kind === "risk").length;
    const rawClosedCount = rawOuts.filter((o) => o.kind === "mitigation").length;
    const needsAttention =
      aggregated.length > 0 || !sv.active || !sv.healthy || Boolean(sv.exposed);

    if (filter === "closed" || filter === "risks") {
      if (aggregated.length > 0) {
        attentionBands.push({ sv, outcomes: aggregated, rawRiskCount, rawClosedCount });
      }
    } else if (needsAttention) {
      attentionBands.push({ sv, outcomes: aggregated, rawRiskCount, rawClosedCount });
    } else {
      quietServices.push(sv);
    }
  });

  if (unattached.length > 0) {
    const vid = "svc:__host__";
    const hasFirewall = unattached.some(
      (u) => u.cls.icon === "firewall" || u.serviceId === vid
    );
    unattached.forEach((u) => {
      u.serviceId = vid;
    });
    const aggregated = aggregateServiceOutcomes(vid, unattached);
    const rawRiskCount = unattached.filter((o) => o.kind === "risk").length;
    const rawClosedCount = unattached.filter((o) => o.kind === "mitigation").length;
    attentionBands.push({
      sv: {
        id: vid,
        name: hasFirewall ? "host / firewall" : "host / kernel",
        kind: "system",
        state: "monitored",
        active: true,
        healthy: rawRiskCount === 0,
        exposed: false,
        last_monitored_at: nodeDetail.node?.last_monitored_at,
      },
      outcomes: aggregated,
      rawRiskCount,
      rawClosedCount,
    });
  }

  attentionBands.sort(
    (a, b) =>
      b.rawRiskCount - a.rawRiskCount ||
      b.outcomes.length - a.outcomes.length ||
      Number(Boolean(b.sv.exposed)) - Number(Boolean(a.sv.exposed)) ||
      String(a.sv?.name || "").localeCompare(String(b.sv?.name || ""))
  );
  quietServices.sort((a, b) => String(a.name || "").localeCompare(String(b.name || "")));

  const visibleBands: ServiceBand[] = [...attentionBands];
  let collapsedQuiet: any[] = [];

  if (filter === "all") {
    const cappedQuiet = quietServices.slice(0, MAX_QUIET_SERVICES_ALL);
    collapsedQuiet = quietServices.slice(MAX_QUIET_SERVICES_ALL);
    cappedQuiet.forEach((sv) => {
      visibleBands.push({ sv, outcomes: [], rawRiskCount: 0, rawClosedCount: 0 });
    });
  } else if (filter === "attention") {
    collapsedQuiet = quietServices;
  }

  // Determine total edge count first so we know whether to suppress edge-label clutter
  const totalEdgeCount =
    visibleBands.length +
    (collapsedQuiet.length > 0 ? 1 : 0) +
    visibleBands.reduce((acc, b) => acc + b.outcomes.length, 0);
  const hideUnselectedEdgeLabels = totalEdgeCount > EDGE_LABEL_HIDE_THRESHOLD;

  // Click-selected causal path isolation
  const focusSvcId = (() => {
    if (!inspected) return null;
    if (inspected.kind === "service") return inspected.data.id;
    if (inspected.kind === "outcome_group") return inspected.group.serviceId;
    return null;
  })();
  const focusGroupId = inspected?.kind === "outcome_group" ? inspected.group.id : null;

  // Generous non-overlapping spacing constants
  const svcH = 84;
  const outH = 52;
  const outGap = 14;
  const bandGap = 28;
  const COL_SVC_X = 340;
  const COL_OUT_X = 780;

  let cursorY = 0;

  visibleBands.forEach(({ sv, outcomes, rawRiskCount, rawClosedCount }) => {
    const outsH =
      outcomes.length > 0 ? outcomes.length * outH + (outcomes.length - 1) * outGap : 0;
    const bandH = Math.max(svcH, outsH);
    const svcY = Math.round(cursorY + (bandH - svcH) / 2);
    const outsStartY = Math.round(cursorY + (bandH - outsH) / 2);

    const svcCol =
      !sv.active || rawRiskCount > 0 ? palette.warn : sv.exposed ? palette.warn : palette.muted;
    const outAccent =
      rawRiskCount > 0 ? palette.crit : rawClosedCount > 0 ? palette.ok : palette.muted;

    const isSvcFocused = focusSvcId === sv.id;
    const svcDimmed = focusSvcId !== null && !isSvcFocused;

    outNodes.push({
      id: sv.id,
      type: "serviceNode",
      position: { x: COL_SVC_X, y: svcY },
      data: {
        service: sv,
        outcomes,
        closedCount: rawClosedCount,
        riskCount: rawRiskCount,
        hasOutcomes: outcomes.length > 0,
        outAccent,
        selected: inspected?.kind === "service" && inspected.data.id === sv.id,
        dimmed: svcDimmed,
        palette,
        onActivate: () => onInspect({ kind: "service", data: sv, outcomes }),
      },
    });

    const nsLabel = sv.ports?.length ? `:${sv.ports[0]}` : sv.exposed ? "public" : undefined;
    const showNsLabel = Boolean(nsLabel) && (!hideUnselectedEdgeLabels || isSvcFocused);

    outEdges.push({
      id: `ns-${sv.id}`,
      source: "host-anchor",
      sourceHandle: "out",
      target: sv.id,
      type: "default",
      animated: false,
      ...(showNsLabel
        ? {
            label: nsLabel,
            labelStyle: { fill: sv.exposed ? palette.warn : mutedLabelFill },
            labelBgStyle: { fill: labelBgFill, stroke: labelBgBorder, strokeWidth: 0.7 },
            labelBgPadding: [5, 2] as [number, number],
            labelBgBorderRadius: 3,
          }
        : {}),
      style: {
        stroke: isSvcFocused ? focusStroke : svcCol,
        strokeWidth: isSvcFocused ? 1.7 : 1.15,
        opacity: svcDimmed ? 0.16 : 1,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: isSvcFocused ? focusStroke : svcCol,
        width: 11,
        height: 11,
      },
    });

    outcomes.forEach((grp, oi) => {
      const oy = outsStartY + oi * (outH + outGap);
      const col = palette[grp.tone];
      const isGroupFocused = focusGroupId === grp.id || (isSvcFocused && !focusGroupId);
      const outDimmed = focusSvcId !== null && !isGroupFocused;
      const showOutLabel = !hideUnselectedEdgeLabels || isGroupFocused;

      outNodes.push({
        id: grp.id,
        type: "outcomeNode",
        position: { x: COL_OUT_X, y: oy },
        data: {
          group: grp,
          tone: grp.tone,
          icon: grp.icon,
          title: grp.title,
          subtitle: grp.subtitle,
          count: grp.count,
          timestamp: grp.latestTimestamp,
          selected: focusGroupId === grp.id,
          dimmed: outDimmed,
          palette,
          onActivate: () => onInspect({ kind: "outcome_group", group: grp }),
        },
      });

      outEdges.push({
        id: `so-${grp.id}`,
        source: sv.id,
        sourceHandle: "out",
        target: grp.id,
        type: "default",
        animated: false,
        ...(showOutLabel
          ? {
              label: grp.edgeLabel,
              labelStyle: { fill: grp.tone === "muted" ? mutedLabelFill : col },
              labelBgStyle: { fill: labelBgFill, stroke: col, strokeOpacity: 0.55, strokeWidth: 0.75 },
              labelBgPadding: [5, 2] as [number, number],
              labelBgBorderRadius: 3,
            }
          : {}),
        style: {
          stroke: col,
          strokeWidth: isGroupFocused ? 1.8 : 1.25,
          strokeDasharray: grp.dashed ? "5 3" : undefined,
          opacity: outDimmed ? 0.14 : 1,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: col, width: 11, height: 11 },
      });
    });

    cursorY += bandH + bandGap;
  });

  if (collapsedQuiet.length > 0) {
    const qId = "quiet-services-summary";
    const dimmed = focusSvcId !== null;
    outNodes.push({
      id: qId,
      type: "summaryNode",
      position: { x: COL_SVC_X, y: cursorY },
      data: {
        services: collapsedQuiet,
        label: `+ ${collapsedQuiet.length} healthy quiet services`,
        selected: inspected?.kind === "quiet_summary",
        dimmed,
        palette,
        onActivate: () => onInspect({ kind: "quiet_summary", services: collapsedQuiet }),
      },
    });
    outEdges.push({
      id: "ns-quiet-summary",
      source: "host-anchor",
      sourceHandle: "out",
      target: qId,
      type: "default",
      animated: false,
      style: {
        stroke: palette.muted,
        strokeWidth: 1.1,
        strokeDasharray: "4 3",
        opacity: dimmed ? 0.14 : 0.7,
      },
    });
    cursorY += outH + bandGap;
  }

  const totalH = Math.max(180, cursorY - bandGap);
  const anchorY = Math.round((totalH - 164) / 2);

  outNodes.unshift({
    id: "host-anchor",
    type: "hostAnchorNode",
    position: { x: 0, y: Math.max(0, anchorY) },
    data: {
      node: nodeDetail.node,
      hasServices: visibleBands.length > 0 || collapsedQuiet.length > 0,
      selected: inspected?.kind === "node",
      palette,
      onActivate: () => onInspect({ kind: "node", data: nodeDetail.node }),
    },
  });

  return {
    rfNodes: outNodes,
    rfEdges: outEdges,
    quietSummaryCount: collapsedQuiet.length,
  };
}
