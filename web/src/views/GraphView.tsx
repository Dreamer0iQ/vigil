import { useMemo, useState } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Breadcrumbs,
  Button,
  Code,
  Group,
  Paper,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Text,
} from "@mantine/core";
import {
  ArrowCounterClockwise,
  ArrowLeft,
  ArrowRight,
  ArrowsClockwise,
  CheckCircle,
  HardDrives,
  ShieldCheck,
  WarningCircle,
} from "@phosphor-icons/react";
import { SentinelLogo } from "../components/SentinelLogo";
import { fmtAgo, fmtTimeShort, fmtUptime, sevColor } from "../api";

interface GraphViewProps {
  overview: any;
  nodeDetail: any;
  selectedNodeId: string | null;
  onSelectNode: (id: string | null) => void;
  onRefresh: () => void;
  onOpenIncident: (incidentId: string) => void;
  onUndoAction: (actionId: string) => void;
}

type InspectorItem =
  | { kind: "node"; data: any }
  | { kind: "service"; data: any }
  | { kind: "mitigation"; data: any }
  | { kind: "risk"; data: any };

interface OutcomeItem {
  id: string;
  kind: "mitigation" | "risk";
  data: any;
  serviceId: string;
  tag: string;
  tone: ToneKey;
  dashed: boolean;
}

type ToneKey = "ok" | "blue" | "teal" | "crit" | "warn" | "muted";

const TONE_COLOR: Record<ToneKey, string> = {
  ok: "var(--vigil-ok)",
  blue: "var(--vigil-info)",
  teal: "#14b8a6",
  crit: "var(--vigil-crit)",
  warn: "var(--vigil-warn)",
  muted: "var(--vigil-border-strong)",
};

const TONE_TEXT: Record<ToneKey, string> = {
  ok: "var(--vigil-ok)",
  blue: "var(--vigil-info)",
  teal: "#2dd4bf",
  crit: "var(--vigil-crit)",
  warn: "var(--vigil-warn)",
  muted: "var(--vigil-muted)",
};

function clip(s: string | undefined, max: number): string {
  const str = (s || "").trim();
  if (str.length <= max) return str;
  return str.slice(0, max - 1) + "…";
}

/** Orthogonal rounded-corner SVG trace router (left-to-right). */
function orthoPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  midX: number,
  radius = 8
): string {
  const dy = y2 - y1;
  if (Math.abs(dy) < 2) {
    return `M ${x1} ${y1} H ${x2}`;
  }
  const dir = dy > 0 ? 1 : -1;
  const maxR = Math.min(
    radius,
    Math.abs(dy) / 2,
    Math.max(0, Math.abs(midX - x1) - 1),
    Math.max(0, Math.abs(x2 - midX) - 1)
  );
  if (maxR < 1.5) {
    return `M ${x1} ${y1} H ${midX} V ${y2} H ${x2}`;
  }
  return [
    `M ${x1} ${y1}`,
    `H ${midX - maxR}`,
    `Q ${midX} ${y1} ${midX} ${y1 + dir * maxR}`,
    `V ${y2 - dir * maxR}`,
    `Q ${midX} ${y2} ${midX + maxR} ${y2}`,
    `H ${x2}`,
  ].join(" ");
}

/** Distribute `count` port Y coordinates evenly along a card height. */
function portY(cardY: number, cardH: number, index: number, count: number): number {
  if (count <= 1) return Math.round(cardY + cardH / 2);
  const pad = Math.min(22, Math.max(12, Math.floor(cardH * 0.16)));
  const usable = Math.max(0, cardH - pad * 2);
  return Math.round(cardY + pad + (usable * index) / (count - 1));
}

function classifyOutcome(kind: "mitigation" | "risk", data: any): {
  tag: string;
  tone: ToneKey;
  dashed: boolean;
} {
  if (kind === "risk") {
    const sev = String(data.severity || "").toLowerCase();
    const isCrit = sev === "critical" || data.verdict === "compromise";
    const isVuln = data.kind === "vuln";
    return {
      tag: isVuln ? (data.kev ? "KEV OPEN" : "OPEN CVE") : isCrit ? "CRITICAL RISK" : "OPEN RISK",
      tone: isCrit ? "crit" : "warn",
      dashed: true,
    };
  }
  const act = String(data.action_type || "").toLowerCase();
  if (data.kind === "action") {
    if (act.includes("freeze")) return { tag: "FREEZE", tone: "blue", dashed: false };
    if (act.includes("disable")) return { tag: "DISABLE", tone: "blue", dashed: false };
    if (act.includes("drop") || act.includes("block") || act.includes("ban")) {
      return { tag: "FIREWALL", tone: "blue", dashed: false };
    }
    return { tag: "POLICY", tone: "blue", dashed: false };
  }
  if (data.kind === "vuln") {
    const isKev = String(data.summary || "").toUpperCase().includes("KEV") || Boolean(data.kev);
    return { tag: isKev ? "KEV QUARANTINE" : "QUARANTINE", tone: "teal", dashed: false };
  }
  const st = String(data.status || "").toUpperCase();
  if (st === "CONTAINED") return { tag: "CONTAINED", tone: "ok", dashed: false };
  return { tag: "RESOLVED", tone: "ok", dashed: false };
}

function EdgeArrowDefs() {
  const entries: Array<[string, string]> = [
    ["ok", "var(--vigil-ok)"],
    ["blue", "var(--vigil-info)"],
    ["teal", "#14b8a6"],
    ["crit", "var(--vigil-crit)"],
    ["warn", "var(--vigil-warn)"],
    ["muted", "var(--vigil-border-strong)"],
  ];
  return (
    <defs>
      {entries.map(([key, color]) => (
        <marker
          key={key}
          id={`vigil-arrow-${key}`}
          viewBox="0 0 8 8"
          refX="7"
          refY="4"
          markerWidth="6"
          markerHeight="6"
          orient="auto"
        >
          <path d="M 1 1 L 7 4 L 1 7 z" fill={color} />
        </marker>
      ))}
    </defs>
  );
}

export function GraphView({
  overview,
  nodeDetail,
  selectedNodeId,
  onSelectNode,
  onRefresh,
  onOpenIncident,
  onUndoAction,
}: GraphViewProps) {
  const [filter, setFilter] = useState("all");
  const [inspected, setInspected] = useState<InspectorItem | null>(null);
  const [hoveredHubNode, setHoveredHubNode] = useState<string | null>(null);
  const [hoveredSvcId, setHoveredSvcId] = useState<string | null>(null);
  const [hoveredOutId, setHoveredOutId] = useState<string | null>(null);

  const nodes: any[] = overview?.nodes || [];
  const hub = overview?.hub || {};
  const totals = overview?.totals || {};

  // ---- Level 1: Hub -> Child Nodes Orthogonal Bus Layout ----
  const hubLayout = useMemo(() => {
    const W = 1040;
    const hubX = 36;
    const hubW = 248;
    const nodeX = 596;
    const nodeW = 408;
    const cardH = 102;
    const gapY = 18;
    const padY = 44;

    const listH = Math.max(1, nodes.length) * cardH + Math.max(0, nodes.length - 1) * gapY;
    const hubH = Math.max(182, Math.min(260, nodes.length * 42 + 60));
    const H = Math.max(360, Math.max(listH, hubH) + padY * 2);
    const hubY = Math.round((H - hubH) / 2);

    const busStart = hubX + hubW + 46;
    const busSpan = 104;

    const placedNodes = nodes.map((n, i) => {
      const y = padY + i * (cardH + gapY) + Math.max(0, (H - padY * 2 - listH) / 2);
      const srcY = portY(hubY, hubH, i, nodes.length);
      const dstY = Math.round(y + cardH / 2);
      const midX =
        nodes.length <= 1
          ? busStart + busSpan / 2
          : Math.round(busStart + (busSpan * i) / Math.max(1, nodes.length - 1));
      const closedCount =
        (n.closed_incidents_count || 0) +
        (n.mitigated_actions_count || 0) +
        (n.quarantined_vulns_count || 0);
      const isBad = n.status === "tampered" || n.status === "offline";
      const tone: ToneKey = isBad ? "crit" : closedCount > 0 ? "ok" : "muted";
      const label = isBad
        ? `KEY DRIFT · ${n.open_incidents_count || 0} open`
        : n.is_local
        ? `LOCAL · ${n.services_count || 0} svc`
        : `Ed25519 · ${closedCount} closed`;

      return { node: n, x: nodeX, y, w: nodeW, h: cardH, srcY, dstY, midX, tone, isBad, closedCount, label };
    });

    return { W, H, hubX, hubY, hubW, hubH, nodeX, placedNodes };
  }, [nodes]);

  // ---- Level 2: 3-Stage Causal Pipeline (Node -> Services -> Outcomes) ----
  const detailLayout = useMemo(() => {
    if (!nodeDetail) return null;
    const allServices: any[] = nodeDetail.services || [];
    const allMitigations: any[] = nodeDetail.mitigations || [];
    const allRisks: any[] = nodeDetail.open_risks || [];

    const rawOutcomes: OutcomeItem[] = [];
    if (filter !== "services" && filter !== "risks") {
      allMitigations.forEach((m) => {
        const cls = classifyOutcome("mitigation", m);
        rawOutcomes.push({
          id: m.id,
          kind: "mitigation",
          data: m,
          serviceId: m.service_id || "",
          tag: cls.tag,
          tone: cls.tone,
          dashed: cls.dashed,
        });
      });
    }
    if (filter !== "services" && filter !== "closed") {
      allRisks.forEach((r) => {
        const cls = classifyOutcome("risk", r);
        rawOutcomes.push({
          id: r.id,
          kind: "risk",
          data: r,
          serviceId: r.service_id || "",
          tag: cls.tag,
          tone: cls.tone,
          dashed: cls.dashed,
        });
      });
    }

    // Group outcomes by service_id so siblings sit adjacent with zero crossings.
    const svcMap = new Map<string, any>();
    allServices.forEach((sv) => svcMap.set(sv.id, sv));

    const grouped = new Map<string, OutcomeItem[]>();
    const unattached: OutcomeItem[] = [];
    rawOutcomes.forEach((o) => {
      if (o.serviceId && svcMap.has(o.serviceId)) {
        const list = grouped.get(o.serviceId) || [];
        list.push(o);
        grouped.set(o.serviceId, list);
      } else {
        unattached.push(o);
      }
    });

    const serviceEntries: Array<{ sv: any; outs: OutcomeItem[] }> = [];
    allServices.forEach((sv) => {
      const outs = grouped.get(sv.id) || [];
      if (filter === "closed" || filter === "risks") {
        if (outs.length > 0) serviceEntries.push({ sv, outs });
      } else {
        serviceEntries.push({ sv, outs });
      }
    });

    if (unattached.length > 0) {
      const virtualId = "svc:__host__";
      const virtualSv = {
        id: virtualId,
        name: "host / kernel",
        kind: "system",
        state: "monitored",
        active: true,
        healthy: !unattached.some((u) => u.kind === "risk"),
        exposed: false,
        last_monitored_at: nodeDetail.node?.last_monitored_at,
      };
      unattached.forEach((u) => {
        u.serviceId = virtualId;
      });
      serviceEntries.push({ sv: virtualSv, outs: unattached });
    }

    // Sort services with most outgoing informative lines first so fan-out reads cleanly.
    serviceEntries.sort((a, b) => b.outs.length - a.outs.length || a.sv.name.localeCompare(b.sv.name));

    const W = 1120;
    const col1X = 24;
    const col1W = 204;
    const col2X = 316;
    const col2W = 256;
    const col3X = 744;
    const col3W = 352;

    const svcH = 88;
    const outH = 62;
    const outGap = 10;
    const groupGap = 24;
    const padTop = 48;
    const padBottom = 32;

    const placedServices: Array<{
      sv: any;
      x: number;
      y: number;
      w: number;
      h: number;
      outsCount: number;
      closedCount: number;
      riskCount: number;
      nodePortY: number;
      nodeMidX: number;
      nodeEdgeLabel: string;
      nodeEdgeTone: ToneKey;
    }> = [];

    const placedOutcomes: Array<{
      item: OutcomeItem;
      x: number;
      y: number;
      w: number;
      h: number;
      srcX: number;
      srcY: number;
      dstX: number;
      dstY: number;
      midX: number;
    }> = [];

    let cursorY = padTop;
    const rawGroupCenters: number[] = [];

    serviceEntries.forEach(({ sv, outs }) => {
      const outsBlockH =
        outs.length > 0 ? outs.length * outH + (outs.length - 1) * outGap : 0;
      const bandH = Math.max(svcH, outsBlockH);
      const svcY = Math.round(cursorY + (bandH - svcH) / 2);
      const outsStartY = Math.round(cursorY + (bandH - outsBlockH) / 2);

      const closedCount = outs.filter((o) => o.kind === "mitigation").length;
      const riskCount = outs.filter((o) => o.kind === "risk").length;
      const nodeEdgeLabel = sv.ports?.length
        ? `:${sv.ports[0]}`
        : sv.exposed
        ? "public"
        : "local";
      const nodeEdgeTone: ToneKey = !sv.active || riskCount > 0 ? "warn" : sv.healthy ? "muted" : "warn";

      placedServices.push({
        sv,
        x: col2X,
        y: svcY,
        w: col2W,
        h: svcH,
        outsCount: outs.length,
        closedCount,
        riskCount,
        nodePortY: 0,
        nodeMidX: 0,
        nodeEdgeLabel,
        nodeEdgeTone,
      });
      rawGroupCenters.push(Math.round(svcY + svcH / 2));

      // Stagger midX bus lanes inside the wide 172px corridor (572..744)
      const laneStart = col2X + col2W + 24;
      const laneEnd = col3X - 104;
      outs.forEach((o, j) => {
        const oy = outsStartY + j * (outH + outGap);
        const sY = portY(svcY, svcH, j, outs.length);
        const dY = Math.round(oy + outH / 2);
        const midX =
          outs.length <= 1
            ? Math.round((laneStart + laneEnd) / 2)
            : Math.round(laneStart + ((laneEnd - laneStart) * j) / Math.max(1, outs.length - 1));
        placedOutcomes.push({
          item: o,
          x: col3X,
          y: oy,
          w: col3W,
          h: outH,
          srcX: col2X + col2W,
          srcY: sY,
          dstX: col3X,
          dstY: dY,
          midX,
        });
      });

      cursorY += bandH + groupGap;
    });

    const H = Math.max(380, cursorY - groupGap + padBottom);
    const nodeH = Math.max(182, Math.min(250, placedServices.length * 36 + 80));
    const nodeY = Math.round((H - nodeH) / 2);

    const nodeLaneStart = col1X + col1W + 20;
    const nodeLaneSpan = Math.max(12, col2X - nodeLaneStart - 46);
    placedServices.forEach((ps, i) => {
      ps.nodePortY = portY(nodeY, nodeH, i, placedServices.length);
      ps.nodeMidX =
        placedServices.length <= 1
          ? Math.round(nodeLaneStart + nodeLaneSpan / 2)
          : Math.round(nodeLaneStart + (nodeLaneSpan * i) / Math.max(1, placedServices.length - 1));
    });

    return {
      W,
      H,
      col1X,
      col1W,
      nodeY,
      nodeH,
      col2X,
      col2W,
      col3X,
      col3W,
      placedServices,
      placedOutcomes,
    };
  }, [nodeDetail, filter]);

  const activeNode = nodeDetail?.node || null;

  // Determine focus isolation target (hover takes precedence over selected service)
  const focusSvcId =
    hoveredSvcId ||
    (hoveredOutId
      ? detailLayout?.placedOutcomes.find((po) => po.item.id === hoveredOutId)?.item.serviceId || null
      : null) ||
    (inspected?.kind === "service" ? inspected.data.id : null);

  return (
    <Stack gap="md">
      {/* Header / Breadcrumbs */}
      <Paper p="sm">
        <Group justify="space-between" wrap="wrap" gap="sm">
          <Group gap="sm">
            {selectedNodeId && (
              <Button
                variant="default"
                leftSection={<ArrowLeft size={14} />}
                onClick={() => {
                  setInspected(null);
                  setHoveredSvcId(null);
                  setHoveredOutId(null);
                  onSelectNode(null);
                }}
              >
                Back to Hub
              </Button>
            )}
            <Breadcrumbs separator="/">
              <Anchor
                size="sm"
                fw={selectedNodeId ? 400 : 600}
                c={selectedNodeId ? "dimmed" : "var(--vigil-text)"}
                onClick={() => {
                  setInspected(null);
                  setHoveredSvcId(null);
                  setHoveredOutId(null);
                  onSelectNode(null);
                }}
              >
                Hub ({hub.name || "local"})
              </Anchor>
              {selectedNodeId && (
                <Text size="sm" fw={600} className="mono">
                  {activeNode?.name || selectedNodeId}
                </Text>
              )}
            </Breadcrumbs>
          </Group>

          <Group gap="xs">
            {selectedNodeId ? (
              <SegmentedControl
                value={filter}
                onChange={setFilter}
                data={[
                  { label: "All", value: "all" },
                  { label: "Closed", value: "closed" },
                  { label: "Services", value: "services" },
                  { label: "Risks", value: "risks" },
                ]}
              />
            ) : (
              <Group gap="xs">
                <Badge variant="light" color="green">
                  {totals.nodes_online || 0}/{totals.nodes_total || 0} online
                </Badge>
                <Badge variant="light" color="gray">
                  {totals.services_total || 0} services
                </Badge>
                <Badge variant="light" color="blue">
                  {totals.closed_total || 0} closed
                </Badge>
                {(totals.open_risks_total || 0) > 0 && (
                  <Badge variant="light" color="red">
                    {totals.open_risks_total} open risks
                  </Badge>
                )}
              </Group>
            )}
            <ActionIcon variant="default" size="md" onClick={onRefresh} title="Refresh graph">
              <ArrowsClockwise size={15} />
            </ActionIcon>
          </Group>
        </Group>
      </Paper>

      {/* SVG Graph Surface */}
      <div className="vigil-graph-canvas">
        {!selectedNodeId ? (
          <svg
            viewBox={`0 0 ${hubLayout.W} ${hubLayout.H}`}
            style={{ width: "100%", minWidth: 780, height: "auto", display: "block" }}
            role="img"
            aria-label="Hub to child node defense graph"
            onMouseLeave={() => setHoveredHubNode(null)}
          >
            <EdgeArrowDefs />

            <text
              x={hubLayout.hubX}
              y={24}
              fill="var(--vigil-subtle)"
              fontSize="11"
              fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
              fontWeight="600"
            >
              1 · WITNESS HUB
            </text>
            <text
              x={hubLayout.nodeX}
              y={24}
              fill="var(--vigil-subtle)"
              fontSize="11"
              fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
              fontWeight="600"
            >
              2 · MONITORED NODES (CLICK TO DRILL DOWN)
            </text>

            {/* Orthogonal bus traces Hub -> Child Nodes */}
            {hubLayout.placedNodes.map((pn) => {
              const x1 = hubLayout.hubX + hubLayout.hubW;
              const x2 = pn.x;
              const color = TONE_COLOR[pn.tone];
              const dimmed = hoveredHubNode !== null && hoveredHubNode !== pn.node.id;
              const pillW = Math.max(108, pn.label.length * 6.6 + 16);
              const pillX = x2 - pillW - 14;

              return (
                <g
                  key={`edge-${pn.node.id}`}
                  style={{ opacity: dimmed ? 0.2 : 1, transition: "opacity 0.15s ease" }}
                >
                  <path
                    d={orthoPath(x1, pn.srcY, x2 - 2, pn.dstY, pn.midX, 8)}
                    fill="none"
                    stroke={color}
                    strokeWidth={hoveredHubNode === pn.node.id || pn.isBad ? 1.8 : 1.35}
                    strokeDasharray={pn.isBad ? "5 4" : undefined}
                    markerEnd={`url(#vigil-arrow-${pn.tone})`}
                  />
                  {/* Source socket port on Hub */}
                  <circle cx={x1} cy={pn.srcY} r="3.2" fill="var(--vigil-surface)" stroke={color} strokeWidth="1.5" />
                  {/* Informative inline label pill on horizontal approach segment */}
                  <rect
                    x={pillX}
                    y={pn.dstY - 10}
                    width={pillW}
                    height="20"
                    rx="4"
                    fill="var(--vigil-canvas)"
                    stroke={pn.isBad ? "var(--vigil-crit)" : "var(--vigil-border-strong)"}
                    strokeWidth="1"
                  />
                  <text
                    x={pillX + pillW / 2}
                    y={pn.dstY + 3.5}
                    textAnchor="middle"
                    fill={TONE_TEXT[pn.tone]}
                    fontSize="10"
                    fontWeight="600"
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  >
                    {pn.label}
                  </text>
                </g>
              );
            })}

            {/* Hub root card */}
            <g>
              <rect
                x={hubLayout.hubX}
                y={hubLayout.hubY}
                width={hubLayout.hubW}
                height={hubLayout.hubH}
                rx="8"
                fill="var(--vigil-surface)"
                stroke="var(--vigil-border-strong)"
                strokeWidth="1.25"
              />
              <foreignObject
                x={hubLayout.hubX + 16}
                y={hubLayout.hubY + 18}
                width={hubLayout.hubW - 32}
                height={hubLayout.hubH - 32}
              >
                <div style={{ display: "flex", flexDirection: "column", justifyContent: "center", gap: 10, height: "100%" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    <SentinelLogo size={32} />
                    <div>
                      <div style={{ fontSize: 15, fontWeight: 600, color: "var(--vigil-text)" }}>
                        {hub.name || "vigil-hub"}
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--vigil-subtle)" }}>
                        {hub.role || "solo"} · {hub.db_engine || "PostgreSQL 16"}
                      </div>
                    </div>
                  </div>
                  <div style={{ height: 1, background: "var(--vigil-border)" }} />
                  <div className="mono num" style={{ fontSize: 11, color: "var(--vigil-muted)", lineHeight: 1.6 }}>
                    <div
                      title={hub.model || hub.provider_preset || "deterministic"}
                      style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}
                    >
                      LLM: {hub.model || hub.provider_preset || "deterministic"}
                    </div>
                    <div>Last check: {fmtAgo(hub.last_monitored_at)}</div>
                    <div>
                      State:{" "}
                      <span
                        style={{
                          color: hub.agent_paused ? "var(--vigil-crit)" : "var(--vigil-ok)",
                          fontWeight: 600,
                        }}
                      >
                        {hub.agent_paused ? "PAUSED" : "ACTIVE"}
                      </span>
                    </div>
                  </div>
                </div>
              </foreignObject>
            </g>

            {/* Child Node cards */}
            {hubLayout.placedNodes.map((pn) => {
              const n = pn.node;
              const accent = pn.isBad ? "var(--vigil-crit)" : "var(--vigil-ok)";
              const dimmed = hoveredHubNode !== null && hoveredHubNode !== n.id;

              return (
                <g
                  key={n.id}
                  className="vigil-graph-node"
                  style={{ opacity: dimmed ? 0.25 : 1, transition: "opacity 0.15s ease" }}
                  onMouseEnter={() => setHoveredHubNode(n.id)}
                  onMouseLeave={() => setHoveredHubNode(null)}
                  onClick={() => {
                    setInspected({ kind: "node", data: n });
                    setHoveredSvcId(null);
                    setHoveredOutId(null);
                    onSelectNode(n.id);
                  }}
                >
                  <rect
                    className="node-frame"
                    x={pn.x}
                    y={pn.y}
                    width={pn.w}
                    height={pn.h}
                    rx="8"
                    fill="var(--vigil-surface)"
                    stroke={pn.isBad ? "var(--vigil-crit)" : hoveredHubNode === n.id ? "var(--vigil-text)" : "var(--vigil-border)"}
                    strokeWidth={pn.isBad || hoveredHubNode === n.id ? 1.4 : 1}
                  />
                  <rect
                    x={pn.x + 1}
                    y={pn.y + 14}
                    width="3"
                    height={pn.h - 28}
                    rx="1.5"
                    fill={accent}
                  />
                  <foreignObject x={pn.x + 16} y={pn.y + 12} width={pn.w - 28} height={pn.h - 20}>
                    <div style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", height: "100%" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                          <span className="mono" style={{ fontSize: 13, fontWeight: 600, color: "var(--vigil-text)" }}>
                            {n.name}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: 10,
                              fontWeight: 600,
                              textTransform: "uppercase",
                              color: accent,
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 4,
                            }}
                          >
                            <span style={{ width: 6, height: 6, borderRadius: 99, background: accent, display: "inline-block" }} />
                            {n.status}
                          </span>
                        </div>
                        <span style={{ fontSize: 11, color: "var(--vigil-subtle)" }}>
                          <ArrowRight size={13} />
                        </span>
                      </div>

                      <div className="mono num" style={{ fontSize: 11, color: "var(--vigil-muted)", display: "flex", gap: 14, flexWrap: "wrap" }}>
                        <span>{n.services_count || 0} svc</span>
                        <span>{n.exposed_ports_count || 0} pub ports</span>
                        <span style={{ color: "var(--vigil-ok)" }}>{pn.closedCount} closed</span>
                        {(n.open_incidents_count || 0) > 0 && (
                          <span style={{ color: "var(--vigil-crit)" }}>{n.open_incidents_count} open</span>
                        )}
                      </div>

                      <div
                        className="mono num"
                        style={{
                          fontSize: 11,
                          color: "var(--vigil-subtle)",
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {n.recent_closures && n.recent_closures.length > 0
                          ? `Last: ${n.recent_closures[0]}`
                          : `Monitored ${fmtAgo(n.last_monitored_at)} · ${n.cloud_provider || "no cloud"}`}
                      </div>
                    </div>
                  </foreignObject>
                </g>
              );
            })}
          </svg>
        ) : !detailLayout ? (
          <Stack align="center" justify="center" p="xl">
            <Text size="sm" c="dimmed">Loading node topology…</Text>
          </Stack>
        ) : (
          <svg
            viewBox={`0 0 ${detailLayout.W} ${detailLayout.H}`}
            style={{ width: "100%", minWidth: 880, height: "auto", display: "block" }}
            role="img"
            aria-label={`Node defense graph for ${activeNode?.name || selectedNodeId}`}
            onMouseLeave={() => {
              setHoveredSvcId(null);
              setHoveredOutId(null);
            }}
          >
            <EdgeArrowDefs />

            {/* Column headers */}
            <text x={detailLayout.col1X} y={26} fill="var(--vigil-subtle)" fontSize="11" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontWeight="600">
              1 · NODE
            </text>
            <text x={detailLayout.col2X} y={26} fill="var(--vigil-subtle)" fontSize="11" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontWeight="600">
              2 · MONITORED SERVICES ({detailLayout.placedServices.length})
            </text>
            <text x={detailLayout.col3X} y={26} fill="var(--vigil-subtle)" fontSize="11" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontWeight="600">
              3 · DEFENSE OUTCOMES ({detailLayout.placedOutcomes.length})
            </text>

            {/* Stage 1 -> Stage 2: Node -> Monitored Services orthogonal traces */}
            {detailLayout.placedServices.map((ps) => {
              const x1 = detailLayout.col1X + detailLayout.col1W;
              const y1 = ps.nodePortY;
              const x2 = ps.x;
              const y2 = Math.round(ps.y + ps.h / 2);
              const color = TONE_COLOR[ps.nodeEdgeTone];
              const isFocused = !focusSvcId || focusSvcId === ps.sv.id;
              const pillW = Math.max(40, ps.nodeEdgeLabel.length * 6.2 + 12);
              const pillX = x2 - pillW - 10;

              return (
                <g key={`ns-${ps.sv.id}`} style={{ opacity: isFocused ? 1 : 0.2, transition: "opacity 0.15s ease" }}>
                  <path
                    d={orthoPath(x1, y1, x2 - 2, y2, ps.nodeMidX, 7)}
                    fill="none"
                    stroke={focusSvcId === ps.sv.id ? "var(--vigil-text)" : color}
                    strokeWidth={focusSvcId === ps.sv.id ? 1.6 : 1.25}
                    markerEnd={`url(#vigil-arrow-${ps.nodeEdgeTone})`}
                  />
                  <circle cx={x1} cy={y1} r="2.8" fill="var(--vigil-surface)" stroke={color} strokeWidth="1.4" />
                  <rect
                    x={pillX}
                    y={y2 - 8.5}
                    width={pillW}
                    height="17"
                    rx="3"
                    fill="var(--vigil-canvas)"
                    stroke="var(--vigil-border)"
                    strokeWidth="1"
                  />
                  <text
                    x={pillX + pillW / 2}
                    y={y2 + 3.2}
                    textAnchor="middle"
                    fill={ps.sv.exposed ? "var(--vigil-warn)" : "var(--vigil-subtle)"}
                    fontSize="9.5"
                    fontWeight="600"
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  >
                    {ps.nodeEdgeLabel}
                  </text>
                </g>
              );
            })}

            {/* Stage 2 -> Stage 3: Service -> Informative Outcome fan-out traces */}
            {detailLayout.placedOutcomes.map((po) => {
              const o = po.item;
              const color = TONE_COLOR[o.tone];
              const isRelated =
                !focusSvcId ||
                (hoveredOutId ? hoveredOutId === o.id : focusSvcId === o.serviceId);
              const pillW = Math.max(66, o.tag.length * 6.3 + 14);
              const pillX = po.dstX - pillW - 12;

              return (
                <g key={`so-${o.id}`} style={{ opacity: isRelated ? 1 : 0.16, transition: "opacity 0.15s ease" }}>
                  <path
                    d={orthoPath(po.srcX, po.srcY, po.dstX - 2, po.dstY, po.midX, 7)}
                    fill="none"
                    stroke={color}
                    strokeWidth={hoveredOutId === o.id || hoveredSvcId === o.serviceId ? 1.85 : 1.35}
                    strokeDasharray={o.dashed ? "5 3" : undefined}
                    markerEnd={`url(#vigil-arrow-${o.tone})`}
                  />
                  {/* Dedicated output socket port on service card right edge */}
                  <circle cx={po.srcX} cy={po.srcY} r="3" fill="var(--vigil-surface)" stroke={color} strokeWidth="1.5" />
                  {/* Informative causal pill on horizontal approach segment */}
                  <rect
                    x={pillX}
                    y={po.dstY - 9}
                    width={pillW}
                    height="18"
                    rx="3.5"
                    fill="var(--vigil-canvas)"
                    stroke={color}
                    strokeOpacity="0.6"
                    strokeWidth="1"
                  />
                  <text
                    x={pillX + pillW / 2}
                    y={po.dstY + 3.2}
                    textAnchor="middle"
                    fill={TONE_TEXT[o.tone]}
                    fontSize="9.2"
                    fontWeight="600"
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  >
                    {o.tag}
                  </text>
                </g>
              );
            })}

            {/* Col 1: Selected Node anchor card */}
            <g
              className="vigil-graph-node"
              onClick={() => {
                setInspected({ kind: "node", data: activeNode });
                setHoveredSvcId(null);
              }}
            >
              <rect
                className="node-frame"
                x={detailLayout.col1X}
                y={detailLayout.nodeY}
                width={detailLayout.col1W}
                height={detailLayout.nodeH}
                rx="8"
                fill="var(--vigil-surface)"
                stroke={
                  activeNode?.status === "tampered"
                    ? "var(--vigil-crit)"
                    : "var(--vigil-border-strong)"
                }
                strokeWidth="1.4"
              />
              <foreignObject
                x={detailLayout.col1X + 14}
                y={detailLayout.nodeY + 14}
                width={detailLayout.col1W - 28}
                height={detailLayout.nodeH - 28}
              >
                <div style={{ display: "flex", flexDirection: "column", justifyContent: "center", gap: 8, height: "100%" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <SentinelLogo size={26} />
                    <div style={{ minWidth: 0 }}>
                      <div
                        className="mono"
                        style={{
                          fontSize: 12.5,
                          fontWeight: 600,
                          color: "var(--vigil-text)",
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {activeNode?.name || selectedNodeId}
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 10,
                          fontWeight: 600,
                          color: activeNode?.status === "online" ? "var(--vigil-ok)" : "var(--vigil-crit)",
                          textTransform: "uppercase",
                        }}
                      >
                        ● {activeNode?.status || "unknown"}
                      </div>
                    </div>
                  </div>
                  <div style={{ height: 1, background: "var(--vigil-border)" }} />
                  <div className="mono num" style={{ fontSize: 10.5, color: "var(--vigil-muted)", lineHeight: 1.6 }}>
                    <div>Heartbeat: {fmtAgo(activeNode?.last_heartbeat)}</div>
                    <div>Monitored: {fmtAgo(activeNode?.last_monitored_at)}</div>
                    <div>Uptime: {fmtUptime(activeNode?.uptime_sec)}</div>
                    <div style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                      Key: {activeNode?.pubkey_fp || "local"}
                    </div>
                    <div>Cloud: {activeNode?.cloud_provider || "none"}</div>
                  </div>
                </div>
              </foreignObject>
            </g>

            {/* Col 2: Monitored Services */}
            {detailLayout.placedServices.map((ps) => {
              const sv = ps.sv;
              const isSelected = inspected?.kind === "service" && inspected.data.id === sv.id;
              const isFocused = !focusSvcId || focusSvcId === sv.id;
              const dotColor = !sv.active
                ? "var(--vigil-crit)"
                : !sv.healthy || ps.riskCount > 0
                ? "var(--vigil-warn)"
                : "var(--vigil-ok)";

              return (
                <g
                  key={sv.id}
                  className="vigil-graph-node"
                  style={{ opacity: isFocused ? 1 : 0.25, transition: "opacity 0.15s ease" }}
                  onMouseEnter={() => setHoveredSvcId(sv.id)}
                  onMouseLeave={() => setHoveredSvcId(null)}
                  onClick={() => setInspected({ kind: "service", data: sv })}
                >
                  <rect
                    className="node-frame"
                    x={ps.x}
                    y={ps.y}
                    width={ps.w}
                    height={ps.h}
                    rx="7"
                    fill="var(--vigil-surface)"
                    stroke={isSelected || hoveredSvcId === sv.id ? "var(--vigil-text)" : "var(--vigil-border-strong)"}
                    strokeWidth={isSelected || hoveredSvcId === sv.id ? 1.5 : 1}
                  />
                  <rect x={ps.x + 1} y={ps.y + 12} width="3" height={ps.h - 24} rx="1.5" fill={dotColor} />
                  <foreignObject x={ps.x + 13} y={ps.y + 9} width={ps.w - 22} height={ps.h - 16}>
                    <div style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", height: "100%" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                        <span
                          className="mono"
                          style={{
                            fontSize: 12,
                            fontWeight: 600,
                            color: "var(--vigil-text)",
                            whiteSpace: "nowrap",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                          }}
                        >
                          {sv.name}
                        </span>
                        <span
                          className="mono"
                          style={{ fontSize: 9.5, fontWeight: 600, color: dotColor, textTransform: "uppercase", flexShrink: 0 }}
                        >
                          {sv.state}
                        </span>
                      </div>

                      <div className="mono num" style={{ fontSize: 10, color: "var(--vigil-muted)", display: "flex", gap: 6 }}>
                        <span>{sv.kind}</span>
                        <span>·</span>
                        <span style={{ color: sv.exposed ? "var(--vigil-warn)" : "var(--vigil-subtle)" }}>
                          {sv.exposed ? "public" : "local"}
                          {sv.ports?.length ? ` :${sv.ports.join(",")}` : ""}
                        </span>
                      </div>

                      <div className="mono num" style={{ fontSize: 10, color: "var(--vigil-subtle)" }}>
                        Checked {fmtAgo(sv.last_monitored_at)} ({fmtTimeShort(sv.last_monitored_at)} UTC)
                      </div>

                      <div className="mono num" style={{ fontSize: 10, display: "flex", gap: 8 }}>
                        <span style={{ color: "var(--vigil-muted)" }}>
                          {ps.outsCount} {ps.outsCount === 1 ? "line" : "lines"}
                        </span>
                        {ps.closedCount > 0 && (
                          <span style={{ color: "var(--vigil-ok)" }}>{ps.closedCount} closed</span>
                        )}
                        {ps.riskCount > 0 && (
                          <span style={{ color: "var(--vigil-crit)" }}>{ps.riskCount} open</span>
                        )}
                      </div>
                    </div>
                  </foreignObject>
                </g>
              );
            })}

            {/* Col 3: Defense Outcomes (Mitigations & Open Risks) */}
            {detailLayout.placedOutcomes.map((po) => {
              const o = po.item;
              const isClosed = o.kind === "mitigation";
              const isSelected = inspected?.kind === o.kind && inspected.data.id === o.data.id;
              const isRelated =
                !focusSvcId ||
                (hoveredOutId ? hoveredOutId === o.id : focusSvcId === o.serviceId);
              const accent = TONE_COLOR[o.tone];

              return (
                <g
                  key={o.id}
                  className="vigil-graph-node"
                  style={{ opacity: isRelated ? 1 : 0.2, transition: "opacity 0.15s ease" }}
                  onMouseEnter={() => setHoveredOutId(o.id)}
                  onMouseLeave={() => setHoveredOutId(null)}
                  onClick={() => setInspected({ kind: o.kind, data: o.data })}
                >
                  <rect
                    className="node-frame"
                    x={po.x}
                    y={po.y}
                    width={po.w}
                    height={po.h}
                    rx="7"
                    fill="var(--vigil-surface)"
                    stroke={isSelected || hoveredOutId === o.id ? "var(--vigil-text)" : o.dashed ? accent : "var(--vigil-border)"}
                    strokeWidth={isSelected || hoveredOutId === o.id ? 1.5 : 1}
                    strokeOpacity={o.dashed && !isSelected && hoveredOutId !== o.id ? 0.6 : 1}
                  />
                  <rect x={po.x + 1} y={po.y + 10} width="3" height={po.h - 20} rx="1.5" fill={accent} />
                  <foreignObject x={po.x + 12} y={po.y + 8} width={po.w - 20} height={po.h - 14}>
                    <div style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", height: "100%" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                        <span
                          className="mono"
                          style={{
                            fontSize: 9.5,
                            fontWeight: 600,
                            color: TONE_TEXT[o.tone],
                            textTransform: "uppercase",
                          }}
                        >
                          {isClosed ? `${o.data.kind} · ${o.data.status}` : `risk · ${o.data.severity}`}
                        </span>
                        <span className="mono num" style={{ fontSize: 10, color: "var(--vigil-subtle)" }}>
                          {fmtAgo(o.data.timestamp)}
                        </span>
                      </div>
                      <div
                        style={{
                          fontSize: 11.5,
                          fontWeight: 500,
                          color: "var(--vigil-text)",
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {isClosed ? o.data.summary : o.data.title}
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 10,
                          color: "var(--vigil-subtle)",
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {o.data.target || o.data.action_type || o.data.kind}
                      </div>
                    </div>
                  </foreignObject>
                </g>
              );
            })}
          </svg>
        )}

        {/* Compact Schematic Legend */}
        <Group
          gap="md"
          px="sm"
          py={8}
          wrap="wrap"
          style={{ borderTop: "1px solid var(--vigil-border)", background: "var(--vigil-surface)" }}
        >
          <Group gap={6}>
            <span style={{ width: 16, height: 2, background: "var(--vigil-ok)", display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Closed / Contained</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 16, height: 2, background: "var(--vigil-info)", display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Policy Action (Freeze / Disable / FW)</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 16, height: 2, background: "#14b8a6", display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">CVE Quarantine</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 16, height: 0, borderTop: "2px dashed var(--vigil-crit)", display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Open Risk / Drift</Text>
          </Group>
          <Text size="xs" c="dimmed" ml="auto" className="mono">
            Hover any service or outcome to isolate causal path
          </Text>
        </Group>
      </div>

      {/* Inspector Panel */}
      <Paper p="sm">
        {!inspected ? (
          <Group gap="xs">
            <HardDrives size={15} color="var(--vigil-subtle)" />
            <Text size="xs" c="dimmed">
              {selectedNodeId
                ? "Click any service, closed mitigation, or open risk on the graph to inspect details and timestamps."
                : "Click a child node card to drill down into monitored services, last check timestamps, and closed mitigations."}
            </Text>
          </Group>
        ) : inspected.kind === "node" ? (
          <Stack gap="xs">
            <Group justify="space-between">
              <Group gap="xs">
                <HardDrives size={16} />
                <Text size="sm" fw={600} className="mono">{inspected.data.name}</Text>
                <Badge variant="light" color={sevColor(inspected.data.status)}>
                  {inspected.data.status}
                </Badge>
              </Group>
              {!selectedNodeId && (
                <Button variant="default" onClick={() => onSelectNode(inspected.data.id)}>
                  Drill down
                </Button>
              )}
            </Group>
            <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs">
              <div>
                <Text size="xs" c="dimmed">Last Monitored</Text>
                <Text size="xs" className="mono num">{fmtAgo(inspected.data.last_monitored_at)} ({fmtTimeShort(inspected.data.last_monitored_at)})</Text>
              </div>
              <div>
                <Text size="xs" c="dimmed">Last Heartbeat</Text>
                <Text size="xs" className="mono num">{fmtAgo(inspected.data.last_heartbeat)}</Text>
              </div>
              <div>
                <Text size="xs" c="dimmed">Uptime</Text>
                <Text size="xs" className="mono num">{fmtUptime(inspected.data.uptime_sec)}</Text>
              </div>
              <div>
                <Text size="xs" c="dimmed">Ed25519 Pin</Text>
                <Code>{clip(inspected.data.pubkey_fp || "local", 24)}</Code>
              </div>
            </SimpleGrid>
          </Stack>
        ) : inspected.kind === "service" ? (
          <Stack gap="xs">
            <Group gap="xs">
              <ShieldCheck size={16} color={inspected.data.healthy ? "var(--vigil-ok)" : "var(--vigil-warn)"} />
              <Text size="sm" fw={600} className="mono">{inspected.data.name}</Text>
              <Text size="xs" c="dimmed" className="mono">{inspected.data.kind}</Text>
              <Badge variant="dot" color={inspected.data.healthy && inspected.data.active ? "green" : "yellow"}>
                {inspected.data.state}
              </Badge>
              {inspected.data.exposed && (
                <Badge variant="light" color="yellow">PUBLIC</Badge>
              )}
            </Group>
            <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs">
              <div>
                <Text size="xs" c="dimmed">Last Monitored</Text>
                <Text size="xs" className="mono num">
                  {fmtAgo(inspected.data.last_monitored_at)} ({fmtTimeShort(inspected.data.last_monitored_at)} UTC)
                </Text>
              </div>
              <div>
                <Text size="xs" c="dimmed">Ports</Text>
                <Text size="xs" className="mono num">
                  {inspected.data.ports?.length ? inspected.data.ports.join(", ") : "none"}
                </Text>
              </div>
              <div>
                <Text size="xs" c="dimmed">User / Restarts</Text>
                <Text size="xs" className="mono num">
                  {inspected.data.user || "—"} · {inspected.data.restarts || 0}
                </Text>
              </div>
              <div>
                <Text size="xs" c="dimmed">Working Dir / Image</Text>
                <Text size="xs" className="mono">{inspected.data.working_dir || inspected.data.image || "—"}</Text>
              </div>
            </SimpleGrid>
          </Stack>
        ) : inspected.kind === "mitigation" ? (
          <Group justify="space-between" wrap="wrap" gap="sm">
            <Stack gap={4}>
              <Group gap="xs">
                <CheckCircle size={16} color="var(--vigil-ok)" />
                <Text size="sm" fw={600}>{inspected.data.summary}</Text>
                <Badge variant="light" color={sevColor(inspected.data.status)}>{inspected.data.status}</Badge>
              </Group>
              <Text size="xs" c="dimmed" className="mono num">
                {inspected.data.kind} · action={inspected.data.action_type || "—"} · target={inspected.data.target || "—"} ·{" "}
                {fmtAgo(inspected.data.timestamp)} ({fmtTimeShort(inspected.data.timestamp)} UTC)
              </Text>
            </Stack>
            <Group gap="xs">
              {inspected.data.incident_id && (
                <Button variant="default" onClick={() => onOpenIncident(inspected.data.incident_id)}>
                  Open Incident
                </Button>
              )}
              {inspected.data.can_undo && (
                <Button
                  variant="light"
                  color="red"
                  leftSection={<ArrowCounterClockwise size={13} />}
                  onClick={() => onUndoAction(String(inspected.data.id).replace(/^act:/, ""))}
                >
                  Undo 24h
                </Button>
              )}
            </Group>
          </Group>
        ) : (
          <Group justify="space-between" wrap="wrap" gap="sm">
            <Stack gap={4}>
              <Group gap="xs">
                <WarningCircle size={16} color="var(--vigil-crit)" />
                <Text size="sm" fw={600}>{inspected.data.title}</Text>
                <Badge variant="light" color={sevColor(inspected.data.severity)}>
                  {inspected.data.severity}
                </Badge>
              </Group>
              <Text size="xs" c="dimmed" className="mono num">
                {inspected.data.kind} · target={inspected.data.target || "—"} · recommended={inspected.data.recommended_action || "manual"} ·{" "}
                {fmtAgo(inspected.data.timestamp)}
              </Text>
            </Stack>
            {inspected.data.incident_id && (
              <Button variant="default" onClick={() => onOpenIncident(inspected.data.incident_id)}>
                Open Incident
              </Button>
            )}
          </Group>
        )}
      </Paper>
    </Stack>
  );
}
