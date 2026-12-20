import { memo, useEffect, useMemo, useRef, useState } from "react";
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
  Bug,
  CheckCircle,
  Clock,
  Cpu,
  Database,
  Globe,
  HardDrives,
  Prohibit,
  ShieldCheck,
  ShieldSlash,
  ShieldWarning,
  Snowflake,
  TerminalWindow,
  WarningCircle,
} from "@phosphor-icons/react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Edge,
  Handle,
  MarkerType,
  Node,
  NodeProps,
  Position,
  ReactFlow,
  useReactFlow,
} from "@xyflow/react";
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

const TONE_HEX = {
  ok: "#22c55e",
  blue: "#3b82f6",
  teal: "#14b8a6",
  crit: "#ff4545",
  warn: "#f5a623",
  muted: "#3f3f46",
} as const;

type ToneKey = keyof typeof TONE_HEX;

function clip(s: string | undefined, max: number): string {
  const str = (s || "").trim();
  if (str.length <= max) return str;
  return str.slice(0, max - 1) + "…";
}

function portTopPct(index: number, count: number): string {
  if (count <= 1) return "50%";
  const pad = count >= 5 ? 14 : 20;
  const pct = pad + ((100 - pad * 2) * index) / (count - 1);
  return `${pct.toFixed(1)}%`;
}

function ServiceIcon({ name }: { name?: string }) {
  const n = (name || "").toLowerCase();
  if (n.includes("postgres") || n.includes("mysql") || n.includes("redis")) {
    return <Database size={14} color="var(--vigil-muted)" />;
  }
  if (n.includes("proxy") || n.includes("gost") || n.includes("socks")) {
    return <ShieldWarning size={14} color="var(--vigil-warn)" />;
  }
  if (n.includes("nginx") || n.includes("caddy") || n.includes("php") || n.includes("apache")) {
    return <Globe size={14} color="var(--vigil-muted)" />;
  }
  if (n.includes("ssh")) {
    return <TerminalWindow size={14} color="var(--vigil-muted)" />;
  }
  return <Cpu size={14} color="var(--vigil-muted)" />;
}

function classifyOutcome(
  kind: "mitigation" | "risk",
  data: any
): { edgeLabel: string; tone: ToneKey; dashed: boolean; shortTitle: string; icon: string } {
  if (kind === "risk") {
    const sev = String(data.severity || "").toLowerCase();
    const isCrit = sev === "critical" || data.verdict === "compromise";
    const isVuln = data.kind === "vuln";
    const title = isVuln
      ? `Open ${clip(data.title, 28)}`
      : clip(data.title, 30);
    return {
      edgeLabel: isVuln ? (data.kev ? "KEV OPEN" : "OPEN CVE") : isCrit ? "CRITICAL" : "OPEN RISK",
      tone: isCrit ? "crit" : "warn",
      dashed: true,
      shortTitle: title,
      icon: isVuln ? "bug" : "risk",
    };
  }
  const act = String(data.action_type || "").toLowerCase();
  if (data.kind === "action") {
    const tgt = clip(data.target || data.action_type, 24);
    if (act.includes("freeze")) {
      return { edgeLabel: "FREEZE", tone: "blue", dashed: false, shortTitle: `Froze ${tgt}`, icon: "freeze" };
    }
    if (act.includes("disable")) {
      return { edgeLabel: "DISABLE", tone: "blue", dashed: false, shortTitle: `Disabled ${tgt}`, icon: "disable" };
    }
    if (act.includes("drop") || act.includes("block") || act.includes("ban")) {
      return { edgeLabel: "FIREWALL", tone: "blue", dashed: false, shortTitle: `Blocked ${tgt}`, icon: "firewall" };
    }
    return { edgeLabel: "POLICY", tone: "blue", dashed: false, shortTitle: clip(data.summary, 30), icon: "shield" };
  }
  if (data.kind === "vuln") {
    const cve = String(data.summary || "").match(/CVE-\d{4}-\d+/i)?.[0] || "CVE";
    const isKev = Boolean(data.kev) || String(data.summary || "").toUpperCase().includes("KEV");
    return {
      edgeLabel: isKev ? "KEV QUARANTINE" : "QUARANTINE",
      tone: "teal",
      dashed: false,
      shortTitle: `Quarantined ${cve}`,
      icon: "bug",
    };
  }
  const st = String(data.status || "").toUpperCase();
  const src = String(data.target || "").toUpperCase();
  return {
    edgeLabel: src === "FANOTIFY" ? "FANOTIFY" : src === "EXPOSURE" ? "EXPOSURE" : st === "CONTAINED" ? "CONTAINED" : "RESOLVED",
    tone: "ok",
    dashed: false,
    shortTitle: clip(data.summary, 30),
    icon: "shield",
  };
}

function OutcomeIcon({ icon, color }: { icon: string; color: string }) {
  switch (icon) {
    case "freeze":
      return <Snowflake size={14} color={color} />;
    case "disable":
      return <Prohibit size={14} color={color} />;
    case "firewall":
      return <ShieldSlash size={14} color={color} />;
    case "bug":
      return <Bug size={14} color={color} />;
    case "risk":
      return <WarningCircle size={14} color={color} />;
    default:
      return <ShieldCheck size={14} color={color} />;
  }
}

// ---- Custom Memoized React Flow Nodes ----

const HubNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const ports: string[] = d.ports || [];
  return (
    <div className="vigil-flow-card" style={{ width: 236, padding: "14px 16px", position: "relative" }}>
      <Group gap={10} wrap="nowrap" mb={10}>
        <SentinelLogo size={30} />
        <div style={{ minWidth: 0 }}>
          <Text size="sm" fw={600} className="mono" truncate>
            {d.name || "vigil-hub"}
          </Text>
          <Text size="xs" c="dimmed" className="mono" truncate>
            {d.role || "hub"} · {d.dbEngine || "PostgreSQL 16"}
          </Text>
        </div>
      </Group>
      <div style={{ height: 1, background: "var(--vigil-border)", marginBottom: 10 }} />
      <Stack gap={3}>
        <Text size="xs" c="dimmed" className="mono" truncate title={d.model}>
          {d.model || "deterministic"}
        </Text>
        <Text size="xs" c="dimmed" className="mono num">
          Checked {fmtAgo(d.lastMonitoredAt)}
        </Text>
        <Group gap={6} mt={2}>
          <span
            className="vigil-status-dot"
            style={{ background: d.paused ? TONE_HEX.crit : TONE_HEX.ok }}
          />
          <Text
            size="xs"
            fw={600}
            className="mono"
            style={{ color: d.paused ? TONE_HEX.crit : TONE_HEX.ok }}
          >
            {d.paused ? "PAUSED" : "ACTIVE"}
          </Text>
        </Group>
      </Stack>

      {ports.map((pid, idx) => (
        <Handle
          key={pid}
          id={`out-${idx}`}
          type="source"
          position={Position.Right}
          style={{
            top: portTopPct(idx, ports.length),
            borderColor: d.portColors?.[idx] || TONE_HEX.muted,
          }}
        />
      ))}
    </div>
  );
});

const ChildNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const n = d.node;
  const isBad = n.status === "tampered" || n.status === "offline";
  const accent = isBad ? TONE_HEX.crit : TONE_HEX.ok;
  const closedCount =
    (n.closed_incidents_count || 0) +
    (n.mitigated_actions_count || 0) +
    (n.quarantined_vulns_count || 0);

  return (
    <div
      className="vigil-flow-card"
      data-danger={isBad ? "true" : undefined}
      style={{
        width: 320,
        padding: "12px 14px",
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${accent}`,
        opacity: d.dimmed ? 0.2 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: accent }} />
      <Group justify="space-between" wrap="nowrap" gap={8} mb={6}>
        <Group gap={7} wrap="nowrap" style={{ minWidth: 0 }}>
          <HardDrives size={14} color="var(--vigil-muted)" />
          <Text size="xs" fw={600} className="mono" truncate>
            {n.name}
          </Text>
          <Group gap={4} wrap="nowrap">
            <span className="vigil-status-dot" style={{ background: accent }} />
            <Text size="xs" fw={600} className="mono" style={{ color: accent, fontSize: 10, textTransform: "uppercase" }}>
              {n.status}
            </Text>
          </Group>
        </Group>
        <ArrowRight size={13} color="var(--vigil-subtle)" />
      </Group>

      <Group gap={12} className="mono num" style={{ fontSize: 11, color: "var(--vigil-muted)" }} mb={4}>
        <span>{n.services_count || 0} svc</span>
        <span style={{ color: closedCount > 0 ? TONE_HEX.ok : undefined }}>{closedCount} closed</span>
        {(n.open_incidents_count || 0) > 0 && (
          <span style={{ color: TONE_HEX.crit }}>{n.open_incidents_count} open</span>
        )}
      </Group>

      <Text size="xs" c="dimmed" className="mono num" truncate style={{ fontSize: 10.5 }}>
        Checked {fmtAgo(n.last_monitored_at)} · {n.cloud_provider || "no cloud"}
      </Text>
    </div>
  );
});

const HostAnchorCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const n = d.node || {};
  const isBad = n.status === "tampered" || n.status === "offline";
  const accent = isBad ? TONE_HEX.crit : TONE_HEX.ok;
  const count = Number(d.serviceCount) || 0;

  return (
    <div
      className="vigil-flow-card"
      data-danger={isBad ? "true" : undefined}
      style={{ width: 204, padding: "12px 14px", cursor: "pointer", position: "relative" }}
    >
      <Group gap={8} wrap="nowrap" mb={8}>
        <SentinelLogo size={26} />
        <div style={{ minWidth: 0 }}>
          <Text size="xs" fw={600} className="mono" truncate>
            {n.name || "node"}
          </Text>
          <Group gap={4} wrap="nowrap">
            <span className="vigil-status-dot" style={{ background: accent }} />
            <Text size="xs" fw={600} className="mono" style={{ color: accent, fontSize: 10, textTransform: "uppercase" }}>
              {n.status || "online"}
            </Text>
          </Group>
        </div>
      </Group>
      <div style={{ height: 1, background: "var(--vigil-border)", marginBottom: 8 }} />
      <Stack gap={2} className="mono num" style={{ fontSize: 10.5, color: "var(--vigil-muted)" }}>
        <div>HB: {fmtAgo(n.last_heartbeat)}</div>
        <div>Monitored: {fmtAgo(n.last_monitored_at)}</div>
        <div>Uptime: {fmtUptime(n.uptime_sec)}</div>
        <div>Cloud: {n.cloud_provider || "none"}</div>
      </Stack>

      {Array.from({ length: count }).map((_, idx) => (
        <Handle
          key={idx}
          id={`svc-${idx}`}
          type="source"
          position={Position.Right}
          style={{
            top: portTopPct(idx, count),
            borderColor: d.portColors?.[idx] || TONE_HEX.muted,
          }}
        />
      ))}
    </div>
  );
});

const ServiceNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const sv = d.service;
  const accent = !sv.active
    ? TONE_HEX.crit
    : !sv.healthy || d.riskCount > 0
    ? TONE_HEX.warn
    : TONE_HEX.ok;
  const outColors: string[] = d.outColors || [];

  return (
    <div
      className="vigil-flow-card"
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 252,
        padding: "10px 12px",
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${accent}`,
        opacity: d.dimmed ? 0.18 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: accent }} />

      <Group justify="space-between" wrap="nowrap" gap={6} mb={4}>
        <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
          <ServiceIcon name={sv.name} />
          <Text size="xs" fw={600} className="mono" truncate>
            {sv.name}
          </Text>
        </Group>
        {sv.exposed && (
          <Badge size="xs" variant="light" color="yellow" style={{ flexShrink: 0 }}>
            PUBLIC
          </Badge>
        )}
      </Group>

      <Group gap={5} wrap="nowrap" mb={4}>
        <Clock size={11} color="var(--vigil-subtle)" />
        <Text size="xs" c="dimmed" className="mono num" style={{ fontSize: 10 }}>
          Checked {fmtAgo(sv.last_monitored_at)} · {fmtTimeShort(sv.last_monitored_at)} UTC
        </Text>
      </Group>

      <Group gap={10} className="mono num" style={{ fontSize: 10 }}>
        <span style={{ color: accent, textTransform: "uppercase", fontWeight: 600 }}>{sv.state}</span>
        {d.closedCount > 0 && <span style={{ color: TONE_HEX.ok }}>{d.closedCount} closed</span>}
        {d.riskCount > 0 && <span style={{ color: TONE_HEX.crit }}>{d.riskCount} open</span>}
      </Group>

      {outColors.map((col, idx) => (
        <Handle
          key={idx}
          id={`out-${idx}`}
          type="source"
          position={Position.Right}
          style={{
            top: portTopPct(idx, outColors.length),
            borderColor: col,
          }}
        />
      ))}
    </div>
  );
});

const OutcomeNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const col = TONE_HEX[d.tone as ToneKey] || TONE_HEX.muted;

  return (
    <div
      className="vigil-flow-card"
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 296,
        height: 48,
        padding: "0 11px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 8,
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${col}`,
        opacity: d.dimmed ? 0.18 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: col }} />
      <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
        <OutcomeIcon icon={d.icon} color={col} />
        <Text size="xs" fw={500} truncate style={{ color: "var(--vigil-text)" }}>
          {d.shortTitle}
        </Text>
      </Group>
      <Text size="xs" c="dimmed" className="mono num" style={{ fontSize: 10, flexShrink: 0 }}>
        {fmtAgo(d.timestamp)}
      </Text>
    </div>
  );
});

const nodeTypes = {
  hubNode: HubNodeCard,
  childNode: ChildNodeCard,
  hostAnchorNode: HostAnchorCard,
  serviceNode: ServiceNodeCard,
  outcomeNode: OutcomeNodeCard,
};

function FitViewHelper({ trigger }: { trigger: string }) {
  const { fitView } = useReactFlow();
  const timerRef = useRef<number | null>(null);
  useEffect(() => {
    const run = () => {
      try {
        void fitView({ padding: 0.12, duration: 0 });
      } catch {
        // ignore if flow unmounted
      }
    };
    const raf = requestAnimationFrame(() => {
      run();
      timerRef.current = window.setTimeout(run, 120);
    });
    return () => {
      cancelAnimationFrame(raf);
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, [fitView, trigger]);
  return null;
}

// ---- Main GraphView Component ----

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
  const [hoverNodeId, setHoverNodeId] = useState<string | null>(null);

  const hub = overview?.hub || {};
  const totals = overview?.totals || {};
  const allNodes: any[] = overview?.nodes || [];
  const activeNode = nodeDetail?.node || null;

  // Build React Flow graph for Level 1 (Hub -> Child Nodes) OR Level 2 (Node -> Services -> Outcomes)
  const { rfNodes, rfEdges } = useMemo(() => {
    const outNodes: Node[] = [];
    const outEdges: Edge[] = [];

    if (!selectedNodeId) {
      // Level 1: Hub -> Child Nodes
      const cardH = 88;
      const gapY = 18;
      const totalH = allNodes.length * cardH + Math.max(0, allNodes.length - 1) * gapY;
      const hubY = Math.max(0, Math.round((totalH - 170) / 2));

      const portColors = allNodes.map((n) => {
        const bad = n.status === "tampered" || n.status === "offline";
        const closed =
          (n.closed_incidents_count || 0) +
          (n.mitigated_actions_count || 0) +
          (n.quarantined_vulns_count || 0);
        return bad ? TONE_HEX.crit : closed > 0 ? TONE_HEX.ok : TONE_HEX.muted;
      });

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
          ports: allNodes.map((n) => n.id),
          portColors,
        },
      });

      allNodes.forEach((n, idx) => {
        const isBad = n.status === "tampered" || n.status === "offline";
        const closedCount =
          (n.closed_incidents_count || 0) +
          (n.mitigated_actions_count || 0) +
          (n.quarantined_vulns_count || 0);
        const tone: ToneKey = isBad ? "crit" : closedCount > 0 ? "ok" : "muted";
        const col = TONE_HEX[tone];
        const label = isBad
          ? `KEY DRIFT · ${n.open_incidents_count || 0} open`
          : n.is_local
          ? `LOCAL · ${n.services_count || 0} svc`
          : `Ed25519 · ${closedCount} closed`;
        const dimmed = hoverNodeId !== null && hoverNodeId !== n.id;

        outNodes.push({
          id: n.id,
          type: "childNode",
          position: { x: 420, y: idx * (cardH + gapY) },
          data: { node: n, dimmed },
        });

        outEdges.push({
          id: `hub-${n.id}`,
          source: "hub-root",
          sourceHandle: `out-${idx}`,
          target: n.id,
          type: "smoothstep",
          animated: isBad,
          label,
          labelStyle: { fill: tone === "muted" ? "#a1a1aa" : col },
          labelBgStyle: { fill: "#09090b", stroke: col, strokeWidth: 0.9 },
          labelBgPadding: [6, 3],
          labelBgBorderRadius: 4,
          style: {
            stroke: col,
            strokeWidth: hoverNodeId === n.id || isBad ? 1.8 : 1.35,
            strokeDasharray: isBad ? "5 4" : undefined,
            opacity: dimmed ? 0.16 : 1,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color: col, width: 14, height: 14 },
        });
      });

      return { rfNodes: outNodes, rfEdges: outEdges };
    }

    // Level 2: 3-Stage Node -> Services -> Defense Outcomes
    if (!nodeDetail) return { rfNodes: [], rfEdges: [] };

    const allServices: any[] = nodeDetail.services || [];
    const rawOutcomes: Array<{
      id: string;
      kind: "mitigation" | "risk";
      data: any;
      serviceId: string;
      cls: ReturnType<typeof classifyOutcome>;
    }> = [];

    if (filter !== "services" && filter !== "risks") {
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
    if (filter !== "services" && filter !== "closed") {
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

    const grouped = new Map<string, typeof rawOutcomes>();
    const unattached: typeof rawOutcomes = [];
    rawOutcomes.forEach((o) => {
      if (o.serviceId && svcMap.has(o.serviceId)) {
        const list = grouped.get(o.serviceId) || [];
        list.push(o);
        grouped.set(o.serviceId, list);
      } else {
        unattached.push(o);
      }
    });

    const groups: Array<{ sv: any; outs: typeof rawOutcomes }> = [];
    allServices.forEach((sv) => {
      const outs = grouped.get(sv.id) || [];
      if (filter === "closed" || filter === "risks") {
        if (outs.length > 0) groups.push({ sv, outs });
      } else {
        groups.push({ sv, outs });
      }
    });

    if (unattached.length > 0) {
      const vid = "svc:__host__";
      unattached.forEach((u) => {
        u.serviceId = vid;
      });
      groups.push({
        sv: {
          id: vid,
          name: "host / kernel",
          kind: "system",
          state: "monitored",
          active: true,
          healthy: !unattached.some((u) => u.kind === "risk"),
          exposed: false,
          last_monitored_at: nodeDetail.node?.last_monitored_at,
        },
        outs: unattached,
      });
    }

    groups.sort((a, b) => b.outs.length - a.outs.length || a.sv.name.localeCompare(b.sv.name));

    const svcH = 80;
    const outH = 46;
    const outGap = 8;
    const bandGap = 18;

    // Resolve focus service for clean hover/select causal path isolation
    const focusSvcId = (() => {
      if (!hoverNodeId) {
        return inspected?.kind === "service" ? inspected.data.id : null;
      }
      if (groups.some((g) => g.sv.id === hoverNodeId)) return hoverNodeId;
      const foundOut = rawOutcomes.find((o) => o.id === hoverNodeId);
      return foundOut ? foundOut.serviceId : null;
    })();
    const focusOutId =
      hoverNodeId && rawOutcomes.some((o) => o.id === hoverNodeId) ? hoverNodeId : null;

    let cursorY = 0;
    const svcPortColors: string[] = [];

    groups.forEach(({ sv, outs }, gi) => {
      const outsH = outs.length > 0 ? outs.length * outH + (outs.length - 1) * outGap : 0;
      const bandH = Math.max(svcH, outsH);
      const svcY = Math.round(cursorY + (bandH - svcH) / 2);
      const outsStartY = Math.round(cursorY + (bandH - outsH) / 2);

      const closedCount = outs.filter((o) => o.kind === "mitigation").length;
      const riskCount = outs.filter((o) => o.kind === "risk").length;
      const svcCol = !sv.active || riskCount > 0 ? TONE_HEX.warn : sv.exposed ? TONE_HEX.warn : TONE_HEX.muted;
      svcPortColors.push(svcCol);

      const svcDimmed = focusSvcId !== null && focusSvcId !== sv.id;
      outNodes.push({
        id: sv.id,
        type: "serviceNode",
        position: { x: 326, y: svcY },
        data: {
          service: sv,
          closedCount,
          riskCount,
          outColors: outs.map((o) => TONE_HEX[o.cls.tone]),
          selected: inspected?.kind === "service" && inspected.data.id === sv.id,
          dimmed: svcDimmed,
        },
      });

      const nsLabel = sv.ports?.length ? `:${sv.ports[0]}` : sv.exposed ? "public" : "local";
      outEdges.push({
        id: `ns-${sv.id}`,
        source: "host-anchor",
        sourceHandle: `svc-${gi}`,
        target: sv.id,
        type: "smoothstep",
        label: nsLabel,
        labelStyle: { fill: sv.exposed ? TONE_HEX.warn : "#71717a" },
        labelBgStyle: { fill: "#09090b", stroke: "#27272a", strokeWidth: 0.8 },
        labelBgPadding: [5, 2],
        labelBgBorderRadius: 3,
        style: {
          stroke: focusSvcId === sv.id ? "#ededed" : svcCol,
          strokeWidth: focusSvcId === sv.id ? 1.7 : 1.25,
          opacity: svcDimmed ? 0.14 : 1,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: focusSvcId === sv.id ? "#ededed" : svcCol, width: 12, height: 12 },
      });

      outs.forEach((o, oi) => {
        const oy = outsStartY + oi * (outH + outGap);
        const col = TONE_HEX[o.cls.tone];
        const outDimmed = focusSvcId !== null && (focusOutId ? focusOutId !== o.id : focusSvcId !== sv.id);

        outNodes.push({
          id: o.id,
          type: "outcomeNode",
          position: { x: 740, y: oy },
          data: {
            itemKind: o.kind,
            raw: o.data,
            tone: o.cls.tone,
            icon: o.cls.icon,
            shortTitle: o.cls.shortTitle,
            timestamp: o.data.timestamp,
            selected: inspected?.kind === o.kind && inspected.data.id === o.id,
            dimmed: outDimmed,
          },
        });

        outEdges.push({
          id: `so-${o.id}`,
          source: sv.id,
          sourceHandle: `out-${oi}`,
          target: o.id,
          type: "smoothstep",
          animated: o.cls.dashed,
          label: o.cls.edgeLabel,
          labelStyle: { fill: col },
          labelBgStyle: { fill: "#09090b", stroke: col, strokeOpacity: 0.65, strokeWidth: 0.8 },
          labelBgPadding: [6, 2],
          labelBgBorderRadius: 3,
          style: {
            stroke: col,
            strokeWidth: !outDimmed && focusSvcId === sv.id ? 1.9 : 1.35,
            strokeDasharray: o.cls.dashed ? "5 3" : undefined,
            opacity: outDimmed ? 0.12 : 1,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color: col, width: 12, height: 12 },
        });
      });

      cursorY += bandH + bandGap;
    });

    const totalH = Math.max(200, cursorY - bandGap);
    const anchorY = Math.round((totalH - 164) / 2);

    outNodes.unshift({
      id: "host-anchor",
      type: "hostAnchorNode",
      position: { x: 0, y: Math.max(0, anchorY) },
      data: {
        node: nodeDetail.node,
        serviceCount: groups.length,
        portColors: svcPortColors,
      },
    });

    return { rfNodes: outNodes, rfEdges: outEdges };
  }, [selectedNodeId, allNodes, hub, nodeDetail, filter, hoverNodeId, inspected]);

  const handleNodeClick = (_: any, node: Node) => {
    if (!selectedNodeId) {
      if (node.type === "childNode") {
        const n = (node.data as any).node;
        setInspected({ kind: "node", data: n });
        setHoverNodeId(null);
        onSelectNode(n.id);
      }
      return;
    }
    if (node.type === "hostAnchorNode") {
      setInspected({ kind: "node", data: (node.data as any).node });
    } else if (node.type === "serviceNode") {
      setInspected({ kind: "service", data: (node.data as any).service });
    } else if (node.type === "outcomeNode") {
      const d = node.data as any;
      setInspected({ kind: d.itemKind, data: d.raw });
    }
  };

  return (
    <Stack gap="sm">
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
                  setHoverNodeId(null);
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
                  setHoverNodeId(null);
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

      {/* Interactive React Flow Canvas */}
      <div className="vigil-flow-wrap">
        <div className="vigil-flow-stage">
          <ReactFlow
            key={selectedNodeId ? `node-${selectedNodeId}-${filter}` : "hub"}
            nodes={rfNodes}
            edges={rfEdges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.12 }}
            minZoom={0.35}
            maxZoom={1.6}
            nodesConnectable={false}
            edgesFocusable={false}
            proOptions={{ hideAttribution: true }}
            onNodeClick={handleNodeClick}
            onNodeMouseEnter={(_, node) => {
              if (node.id !== "hub-root" && node.id !== "host-anchor") {
                setHoverNodeId(node.id);
              }
            }}
            onNodeMouseLeave={() => setHoverNodeId(null)}
            onPaneClick={() => setHoverNodeId(null)}
          >
            <FitViewHelper trigger={`${selectedNodeId || "hub"}:${filter}:${rfNodes.length}`} />
            <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="var(--vigil-dot)" />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>

        {/* Non-overlapping legend footer */}
        <Group
          gap="md"
          px="sm"
          py={7}
          style={{
            borderTop: "1px solid var(--vigil-border)",
            background: "var(--vigil-surface)",
            flexShrink: 0,
          }}
        >
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: TONE_HEX.ok, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Closed</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: TONE_HEX.blue, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Action</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: TONE_HEX.teal, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Quarantine</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 0, borderTop: `2px dashed ${TONE_HEX.crit}`, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Open Risk</Text>
          </Group>
          <Text size="xs" c="dimmed" ml="auto" className="mono">
            {selectedNodeId ? "Drag / scroll to zoom · Hover to isolate path" : "Click any node to drill down into services"}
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
                ? "Click any service, closed mitigation, or open risk on the graph to inspect details, exact timestamps, or undo actions."
                : "Click any child node to open its service defense graph."}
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
              <ServiceIcon name={inspected.data.name} />
              <Text size="sm" fw={600} className="mono">{inspected.data.name}</Text>
              <Text size="xs" c="dimmed" className="mono">{inspected.data.kind}</Text>
              <Badge variant="dot" color={inspected.data.healthy && inspected.data.active ? "green" : "yellow"}>
                {inspected.data.state}
              </Badge>
              {inspected.data.exposed && <Badge variant="light" color="yellow">PUBLIC</Badge>}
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
                <CheckCircle size={16} color={TONE_HEX.ok} />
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
                <WarningCircle size={16} color={TONE_HEX.crit} />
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
