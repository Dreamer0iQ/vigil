import { memo, useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Breadcrumbs,
  Button,
  Group,
  Paper,
  SegmentedControl,
  SimpleGrid,
  Skeleton,
  Stack,
  Text,
  useComputedColorScheme,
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
  Stack as StackIcon,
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
import "@xyflow/react/dist/style.css";
import "./graph.css";
import { SentinelLogo } from "../components/SentinelLogo";
import { fmtAgo, fmtTimeShort, fmtUptime, handleKeyboardActivate, humanizeActionLabel, sevColor } from "../api";

interface GraphViewProps {
  overview: any;
  nodeDetail: any;
  overviewLoading?: boolean;
  overviewError?: string | null;
  nodeLoading?: boolean;
  nodeError?: string | null;
  selectedNodeId: string | null;
  onSelectNode: (id: string | null) => void;
  onRefresh: () => void;
  onOpenIncident: (incidentId: string) => void;
  onUndoAction: (actionId: string) => void;
}

function isGraphMitigationUndoable(data: any): boolean {
  if (!data?.can_undo) return false;
  if (!data.undo_expires_at) return true;
  const exp = Date.parse(String(data.undo_expires_at));
  return Number.isFinite(exp) && exp > Date.now();
}

interface RawOutcome {
  id: string;
  kind: "mitigation" | "risk";
  data: any;
  serviceId: string;
  cls: ReturnType<typeof classifyOutcome>;
}

interface AggregatedOutcome {
  id: string;
  kind: "mitigation" | "risk";
  serviceId: string;
  title: string;
  subtitle?: string;
  edgeLabel: string;
  tone: ToneKey;
  dashed: boolean;
  icon: string;
  count: number;
  latestTimestamp: string;
  items: RawOutcome[];
}

type InspectorItem =
  | { kind: "node"; data: any }
  | { kind: "service"; data: any; outcomes: AggregatedOutcome[] }
  | { kind: "outcome_group"; group: AggregatedOutcome }
  | { kind: "quiet_summary"; services: any[] };

const TONE_HEX_DARK = {
  ok: "#22c55e",
  blue: "#3b82f6",
  teal: "#14b8a6",
  crit: "#ff4545",
  warn: "#f5a623",
  muted: "#71717a",
} as const;

const TONE_HEX_LIGHT = {
  ok: "#15803d",
  blue: "#1d4ed8",
  teal: "#0f766e",
  crit: "#b91c1c",
  warn: "#b45309",
  muted: "#52525b",
} as const;

type ToneKey = keyof typeof TONE_HEX_DARK;
type TonePalette = Record<ToneKey, string>;

const MAX_QUIET_SERVICES_ALL = 20;
const MAX_OUTCOME_CARDS_PER_SVC = 5;
const EDGE_LABEL_HIDE_THRESHOLD = 6;

function clip(s: string | undefined, max: number): string {
  const str = (s || "").trim();
  if (str.length <= max) return str;
  return str.slice(0, max - 1) + "…";
}

function ServiceIcon({ name }: { name?: string }) {
  const n = (name || "").toLowerCase();
  if (n.includes("firewall")) {
    return <ShieldSlash size={14} color="var(--vigil-muted)" />;
  }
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

function formatActionSummary(actionType?: string, target?: string, fallback?: string): string {
  const label = humanizeActionLabel(actionType);
  const tgt = String(target || "").trim();
  if (tgt) return `${label} → ${tgt}`;
  if (actionType) return label;
  return String(fallback || label);
}

function classifyOutcome(
  kind: "mitigation" | "risk",
  data: any
): { edgeLabel: string; tone: ToneKey; dashed: boolean; shortTitle: string; icon: string } {
  if (kind === "risk") {
    const sev = String(data.severity || "").toLowerCase();
    const isCrit = sev === "critical" || data.verdict === "compromise";
    const isVuln = data.kind === "vuln";
    const title = isVuln ? `Open ${clip(data.title, 26)}` : clip(data.title, 28);
    return {
      edgeLabel: isVuln ? (data.kev ? "KEV" : "CVE") : isCrit ? "CRITICAL" : "RISK",
      tone: isCrit ? "crit" : "warn",
      dashed: true,
      shortTitle: title,
      icon: isVuln ? "bug" : "risk",
    };
  }
  const act = String(data.action_type || "").toLowerCase();
  if (data.kind === "action") {
    const label = humanizeActionLabel(data.action_type);
    const tgt = clip(data.target || "", 18);
    const shortTitle = tgt ? clip(`${label} → ${tgt}`, 30) : clip(label, 30);
    if (act.includes("freeze")) {
      return { edgeLabel: "FREEZE", tone: "blue", dashed: false, shortTitle, icon: "freeze" };
    }
    if (act.includes("disable")) {
      return { edgeLabel: "DISABLE", tone: "blue", dashed: false, shortTitle, icon: "disable" };
    }
    if (act.includes("drop") || act.includes("block") || act.includes("ban")) {
      return { edgeLabel: "FIREWALL", tone: "blue", dashed: false, shortTitle, icon: "firewall" };
    }
    if (act.includes("kill")) {
      return { edgeLabel: "KILL", tone: "blue", dashed: false, shortTitle, icon: "disable" };
    }
    if (act.includes("restart")) {
      return { edgeLabel: "RESTART", tone: "blue", dashed: false, shortTitle, icon: "shield" };
    }
    return { edgeLabel: "POLICY", tone: "blue", dashed: false, shortTitle, icon: "shield" };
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
    shortTitle: clip(data.summary, 28),
    icon: "shield",
  };
}

function outcomeGroupKey(o: RawOutcome): { key: string; groupLabel?: string } {
  // Collapse all open CVEs on a service into one clean card
  if (o.kind === "risk" && o.data.kind === "vuln") {
    return { key: "risk:vuln", groupLabel: "Open CVEs" };
  }
  // Collapse all quarantined CVEs on a service into one clean card
  if (o.kind === "mitigation" && o.data.kind === "vuln") {
    return { key: "mit:vuln", groupLabel: "Quarantined CVEs" };
  }
  // Collapse actions of the same action_type
  if (o.kind === "mitigation" && o.data.kind === "action") {
    const act = String(o.data.action_type || "policy").toLowerCase();
    return { key: `mit:action:${act}` };
  }
  // Collapse incidents/risks/mitigations with identical title (e.g., BINARY_SHA256_CHANGED x53)
  const rawTitle = String(o.data.title || o.data.summary || o.cls.shortTitle || "").trim();
  const norm = rawTitle.toLowerCase();
  if (norm) {
    return { key: `${o.kind}:title:${norm}` };
  }
  const src = String(o.data.target || o.data.source || o.data.kind || "event").toLowerCase();
  return { key: `${o.kind}:cat:${src}` };
}

function aggregateServiceOutcomes(serviceId: string, rawItems: RawOutcome[]): AggregatedOutcome[] {
  if (rawItems.length === 0) return [];

  const buckets = new Map<string, { groupLabel?: string; items: RawOutcome[] }>();
  for (const item of rawItems) {
    const { key, groupLabel } = outcomeGroupKey(item);
    const existing = buckets.get(key);
    if (!existing) {
      buckets.set(key, { groupLabel, items: [item] });
    } else {
      existing.items.push(item);
    }
  }

  const groups: AggregatedOutcome[] = [];
  for (const [bKey, { groupLabel, items }] of buckets.entries()) {
    items.sort((a, b) => {
      if (a.cls.tone === "crit" && b.cls.tone !== "crit") return -1;
      if (b.cls.tone === "crit" && a.cls.tone !== "crit") return 1;
      return (Date.parse(b.data.timestamp || "") || 0) - (Date.parse(a.data.timestamp || "") || 0);
    });

    const lead = items[0];
    const hasCrit = items.some((i) => i.cls.tone === "crit");
    const tone: ToneKey = hasCrit ? "crit" : lead.cls.tone;

    let title = lead.cls.shortTitle;
    let subtitle: string | undefined;

    if (bKey === "risk:vuln") {
      const kevCount = items.filter((i) => Boolean(i.data.kev)).length;
      const patchCount = items.filter((i) => Boolean(i.data.patch_available)).length;
      title = items.length === 1 ? lead.cls.shortTitle : `Open CVEs (${items.length})`;
      if (kevCount > 0) subtitle = `${kevCount} KEV`;
      else if (patchCount > 0) subtitle = `${patchCount} patchable`;
    } else if (bKey === "mit:vuln") {
      title = items.length === 1 ? lead.cls.shortTitle : `Quarantined CVEs (${items.length})`;
    } else if (bKey.startsWith("mit:action:") && items.length > 1) {
      const act = String(lead.data.action_type || "").toLowerCase();
      if (act.includes("drop") || act.includes("block") || act.includes("ban")) {
        title = `Firewall blocks (${items.length})`;
      } else if (act.includes("freeze")) {
        title = `Frozen processes (${items.length})`;
      } else if (act.includes("disable")) {
        title = `Disabled services (${items.length})`;
      } else {
        title = `${clip(humanizeActionLabel(lead.data.action_type), 22)} (${items.length})`;
      }
    } else if (groupLabel && items.length > 1) {
      title = `${groupLabel} (${items.length})`;
    }

    groups.push({
      id: `grp:${serviceId}:${bKey}`,
      kind: lead.kind,
      serviceId,
      title,
      subtitle,
      edgeLabel: lead.cls.edgeLabel,
      tone,
      dashed: lead.cls.dashed,
      icon: lead.cls.icon,
      count: items.length,
      latestTimestamp: lead.data.timestamp || "",
      items,
    });
  }

  groups.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "risk" ? -1 : 1;
    if (a.tone === "crit" && b.tone !== "crit") return -1;
    if (b.tone === "crit" && a.tone !== "crit") return 1;
    if (b.count !== a.count) return b.count - a.count;
    return (Date.parse(b.latestTimestamp) || 0) - (Date.parse(a.latestTimestamp) || 0);
  });

  // Strictly cap to MAX_OUTCOME_CARDS_PER_SVC (5): keep top 4 + 1 clean combined overflow card
  if (groups.length <= MAX_OUTCOME_CARDS_PER_SVC) {
    return groups;
  }

  const head = groups.slice(0, MAX_OUTCOME_CARDS_PER_SVC - 1);
  const tail = groups.slice(MAX_OUTCOME_CARDS_PER_SVC - 1);
  const tailItems = tail.flatMap((g) => g.items);
  const hasRisk = tail.some((g) => g.kind === "risk");
  const hasCrit = tail.some((g) => g.tone === "crit");
  const latestTs = tail.reduce((best, g) => {
    return (Date.parse(g.latestTimestamp) || 0) > (Date.parse(best) || 0) ? g.latestTimestamp : best;
  }, tail[0].latestTimestamp);

  head.push({
    id: `grp:${serviceId}:more`,
    kind: hasRisk ? "risk" : "mitigation",
    serviceId,
    title: `+ ${tailItems.length} more ${hasRisk ? "events" : "mitigations"}`,
    subtitle: `${tail.length} groups`,
    edgeLabel: hasRisk ? "MORE RISKS" : "MORE",
    tone: hasCrit ? "crit" : hasRisk ? "warn" : "muted",
    dashed: hasRisk,
    icon: hasRisk ? "risk" : "shield",
    count: tailItems.length,
    latestTimestamp: latestTs,
    items: tailItems,
  });

  return head;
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

// ---- Custom Memoized React Flow Nodes (single handle per side, fixed heights matching layout) ----

const HubNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  return (
    <div className="vigil-flow-card" style={{ width: 236, padding: "14px 16px", position: "relative" }}>
      <Group gap={10} wrap="nowrap" mb={10}>
        <SentinelLogo size={30} />
        <div style={{ minWidth: 0 }}>
          <Text size="sm" fw={600} className="mono" truncate>
            {d.name || "vigil-hub"}
          </Text>
          <Text size="xs" c="dimmed" className="mono" truncate>
            {d.role || "hub"}{d.dbEngine ? ` · ${d.dbEngine}` : ""}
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
            style={{ background: d.paused ? palette.crit : palette.ok }}
          />
          <Text
            size="xs"
            fw={600}
            className="mono"
            style={{ color: d.paused ? palette.crit : palette.ok }}
          >
            {d.paused ? "Paused" : "Active"}
          </Text>
        </Group>
      </Stack>

      {d.hasChildren && (
        <Handle
          id="out"
          type="source"
          position={Position.Right}
          style={{ borderColor: "var(--vigil-border-strong)" }}
        />
      )}
    </div>
  );
});

const ChildNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const n = d.node;
  const isBad = n.status === "tampered" || n.status === "offline";
  const accent = isBad ? palette.crit : palette.ok;
  const closedCount =
    (n.closed_incidents_count || 0) +
    (n.mitigated_actions_count || 0) +
    (n.quarantined_vulns_count || 0);

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect node ${n.name} (${n.status || "online"})`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-danger={isBad ? "true" : undefined}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 320,
        minHeight: 88,
        padding: "12px 14px",
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${accent}`,
        opacity: d.dimmed ? 0.25 : 1,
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
            <Text size="xs" fw={500} className="mono" style={{ color: accent, fontSize: 11 }}>
              {n.status}
            </Text>
          </Group>
        </Group>
        <ArrowRight size={13} color="var(--vigil-subtle)" />
      </Group>

      <Group gap={12} className="mono num" style={{ fontSize: 11, color: "var(--vigil-muted)" }} mb={4}>
        <span>{n.services_count || 0} svc</span>
        <span style={{ color: closedCount > 0 ? palette.ok : undefined }}>{closedCount} closed</span>
        {(n.open_incidents_count || 0) > 0 && (
          <span style={{ color: palette.crit }}>{n.open_incidents_count} open</span>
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
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const n = d.node || {};
  const isBad = n.status === "tampered" || n.status === "offline";
  const accent = isBad ? palette.crit : palette.ok;

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect host ${n.name || "node"}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-danger={isBad ? "true" : undefined}
      data-selected={d.selected ? "true" : undefined}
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
            <Text size="xs" fw={500} className="mono" style={{ color: accent, fontSize: 11 }}>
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

      {d.hasServices && (
        <Handle
          id="out"
          type="source"
          position={Position.Right}
          style={{ borderColor: accent }}
        />
      )}
    </div>
  );
});

const ServiceNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const sv = d.service;
  const accent = !sv.active
    ? palette.crit
    : !sv.healthy || d.riskCount > 0
    ? palette.warn
    : palette.ok;

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect service ${sv.name}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 256,
        height: 84,
        padding: "10px 12px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${accent}`,
        opacity: d.dimmed ? 0.22 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: accent }} />

      <Group justify="space-between" wrap="nowrap" gap={6}>
        <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
          <ServiceIcon name={sv.name} />
          <Text size="xs" fw={600} className="mono" truncate>
            {sv.name}
          </Text>
        </Group>
        {sv.exposed && (
          <Text size="xs" fw={500} style={{ color: palette.warn, fontSize: 10.5, flexShrink: 0 }}>
            Public
          </Text>
        )}
      </Group>

      <Group gap={5} wrap="nowrap">
        <Clock size={11} color="var(--vigil-subtle)" />
        <Text size="xs" c="dimmed" className="mono num" style={{ fontSize: 10 }} truncate>
          Checked {fmtAgo(sv.last_monitored_at)} · {fmtTimeShort(sv.last_monitored_at)} UTC
        </Text>
      </Group>

      <Group gap={10} className="mono num" style={{ fontSize: 10.5 }}>
        <span style={{ color: accent, fontWeight: 500 }}>{sv.state}</span>
        {d.closedCount > 0 && <span style={{ color: palette.ok }}>{d.closedCount} closed</span>}
        {d.riskCount > 0 && <span style={{ color: palette.crit }}>{d.riskCount} open</span>}
      </Group>

      {d.hasOutcomes && (
        <Handle
          id="out"
          type="source"
          position={Position.Right}
          style={{ borderColor: d.outAccent || palette.muted }}
        />
      )}
    </div>
  );
});

const OutcomeNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const col = palette[d.tone as ToneKey] || palette.muted;

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect ${d.title}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 304,
        height: 52,
        padding: "0 12px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 10,
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${col}`,
        opacity: d.dimmed ? 0.22 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: col }} />
      <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
        <OutcomeIcon icon={d.icon} color={col} />
        <div style={{ minWidth: 0 }}>
          <Group gap={6} wrap="nowrap">
            <Text size="xs" fw={500} truncate style={{ color: "var(--vigil-text)" }}>
              {d.title}
            </Text>
            {d.count > 1 && !String(d.title).includes(`(${d.count})`) && !String(d.title).startsWith("+ ") && (
              <span className="vigil-count-chip" style={{ flexShrink: 0 }}>
                ×{d.count}
              </span>
            )}
          </Group>
          {d.subtitle && (
            <Text size="xs" c="dimmed" className="mono" style={{ fontSize: 10 }} truncate>
              {d.subtitle}
            </Text>
          )}
        </div>
      </Group>
      <Text size="xs" c="dimmed" className="mono num" style={{ fontSize: 10, flexShrink: 0 }}>
        {fmtAgo(d.timestamp)}
      </Text>
    </div>
  );
});

const SummaryCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect ${d.label}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 256,
        height: 52,
        padding: "0 12px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 8,
        cursor: "pointer",
        position: "relative",
        borderStyle: "dashed",
        opacity: d.dimmed ? 0.22 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: palette.muted }} />
      <Group gap={7} wrap="nowrap" style={{ minWidth: 0 }}>
        <StackIcon size={13} color="var(--vigil-subtle)" />
        <Text size="xs" c="dimmed" fw={500} truncate>
          {d.label}
        </Text>
      </Group>
      <Text size="xs" c="dimmed" className="mono" style={{ fontSize: 10, flexShrink: 0 }}>
        inspect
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
  summaryNode: SummaryCard,
};

function FitViewHelper({ trigger }: { trigger: string }) {
  const { fitView } = useReactFlow();
  const timerRef = useRef<number | null>(null);
  useEffect(() => {
    const run = () => {
      try {
        void fitView({ padding: 0.16, maxZoom: 1.15, duration: 0 });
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
  overviewLoading,
  overviewError,
  nodeLoading,
  nodeError,
  selectedNodeId,
  onSelectNode,
  onRefresh,
  onOpenIncident,
  onUndoAction,
}: GraphViewProps) {
  const colorScheme = useComputedColorScheme("dark");
  const isDark = colorScheme === "dark";
  const palette: TonePalette = isDark ? TONE_HEX_DARK : TONE_HEX_LIGHT;
  const focusStroke = isDark ? "#ededed" : "#111113";
  const labelBgFill = isDark ? "#09090b" : "#fafafa";
  const labelBgBorder = isDark ? "#27272a" : "#d4d4d8";
  const mutedLabelFill = isDark ? "#a1a1aa" : "#52525b";

  const [filter, setFilter] = useState("attention");
  const [inspected, setInspected] = useState<InspectorItem | null>(null);

  useEffect(() => {
    setInspected(null);
  }, [selectedNodeId]);

  const hub = overview?.hub || {};
  const totals = overview?.totals || {};
  const allNodes: any[] = overview?.nodes || [];
  const activeNode = nodeDetail?.node || null;
  const activeError = selectedNodeId ? nodeError : overviewError;
  const isNodeLoading = Boolean(selectedNodeId && (nodeLoading ?? (!nodeDetail && !nodeError)));
  const isHubLoading = Boolean(!selectedNodeId && (overviewLoading ?? (!overview && !overviewError)));

  const { rfNodes, rfEdges, quietSummaryCount } = useMemo(() => {
    const outNodes: Node[] = [];
    const outEdges: Edge[] = [];

    if (!selectedNodeId) {
      // Level 1: Hub -> Child Nodes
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
              setInspected({ kind: "node", data: n });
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

    // Level 2: 3-Stage Node -> Services -> Aggregated Defense Outcomes
    if (!nodeDetail) return { rfNodes: [], rfEdges: [], quietSummaryCount: 0 };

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
          onActivate: () => setInspected({ kind: "service", data: sv, outcomes }),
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
            onActivate: () => setInspected({ kind: "outcome_group", group: grp }),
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
          onActivate: () => setInspected({ kind: "quiet_summary", services: collapsedQuiet }),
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
        onActivate: () => setInspected({ kind: "node", data: nodeDetail.node }),
      },
    });

    return {
      rfNodes: outNodes,
      rfEdges: outEdges,
      quietSummaryCount: collapsedQuiet.length,
    };
  }, [
    selectedNodeId,
    allNodes,
    hub,
    nodeDetail,
    filter,
    inspected,
    palette,
    focusStroke,
    labelBgFill,
    labelBgBorder,
    mutedLabelFill,
    onSelectNode,
  ]);

  const handleNodeClick = (_: any, node: Node) => {
    if (!selectedNodeId) {
      if (node.type === "childNode") {
        const n = (node.data as any).node;
        setInspected({ kind: "node", data: n });
        onSelectNode(n.id);
      }
      return;
    }
    const d = node.data as any;
    if (node.type === "hostAnchorNode") {
      setInspected({ kind: "node", data: d.node });
    } else if (node.type === "serviceNode") {
      setInspected({ kind: "service", data: d.service, outcomes: d.outcomes || [] });
    } else if (node.type === "outcomeNode") {
      setInspected({ kind: "outcome_group", group: d.group });
    } else if (node.type === "summaryNode") {
      setInspected({ kind: "quiet_summary", services: d.services || [] });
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
                  onSelectNode(null);
                }}
              >
                Back to Hub
              </Button>
            )}
            <Breadcrumbs separator="/">
              <Anchor
                component="button"
                type="button"
                size="sm"
                fw={selectedNodeId ? 400 : 600}
                c={selectedNodeId ? "dimmed" : "var(--vigil-text)"}
                onClick={() => {
                  setInspected(null);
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
                onChange={(val) => {
                  setFilter(val);
                  setInspected(null);
                }}
                data={[
                  { label: "Attention", value: "attention" },
                  { label: "Mitigated", value: "closed" },
                  { label: "Open Risks", value: "risks" },
                  { label: "All (capped)", value: "all" },
                ]}
              />
            ) : (
              <Group gap="sm">
                <Text size="xs" c="dimmed" className="num">
                  <span style={{ color: "var(--vigil-ok)", fontWeight: 500 }}>
                    {totals.nodes_online || 0}/{totals.nodes_total || 0}
                  </span>{" "}
                  online
                </Text>
                <Text size="xs" c="dimmed" className="num">
                  {totals.services_total || 0} services
                </Text>
                <Text size="xs" c="dimmed" className="num">
                  {totals.closed_total || 0} mitigated
                </Text>
                {(totals.open_risks_total || 0) > 0 && (
                  <Text size="xs" fw={500} className="num" style={{ color: "var(--vigil-crit)" }}>
                    {totals.open_risks_total} open risks
                  </Text>
                )}
              </Group>
            )}
            <ActionIcon variant="subtle" color="gray" size="md" onClick={onRefresh} title="Refresh graph" aria-label="Refresh graph">
              <ArrowsClockwise size={15} />
            </ActionIcon>
          </Group>
        </Group>
      </Paper>

      {/* Interactive React Flow Canvas */}
      <div className="vigil-flow-wrap">
        <div className="vigil-flow-stage">
          {isNodeLoading || isHubLoading ? (
            <div
              style={{
                height: "100%",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 24,
                padding: 24,
              }}
            >
              <Group gap="xl" align="center" wrap="nowrap" style={{ maxWidth: 860, width: "100%", justifyContent: "center" }}>
                <Paper p="sm" w={204} style={{ background: "var(--vigil-surface)" }}>
                  <Stack gap="xs">
                    <Group gap="xs" wrap="nowrap">
                      <Skeleton height={26} width={26} radius="sm" />
                      <Stack gap={6} style={{ flex: 1 }}>
                        <Skeleton height={12} width="75%" radius="xs" />
                        <Skeleton height={10} width="45%" radius="xs" />
                      </Stack>
                    </Group>
                    <Skeleton height={1} width="100%" />
                    <Skeleton height={10} width="80%" radius="xs" />
                    <Skeleton height={10} width="65%" radius="xs" />
                    <Skeleton height={10} width="70%" radius="xs" />
                  </Stack>
                </Paper>
                <Stack gap="sm" w={256}>
                  <Skeleton height={76} radius="sm" />
                  <Skeleton height={76} radius="sm" />
                  {selectedNodeId && <Skeleton height={76} radius="sm" />}
                </Stack>
                {selectedNodeId && (
                  <Stack gap="xs" w={280} visibleFrom="md">
                    <Skeleton height={48} radius="sm" />
                    <Skeleton height={48} radius="sm" />
                    <Skeleton height={48} radius="sm" />
                  </Stack>
                )}
              </Group>
              <Text size="xs" c="dimmed" className="mono">
                {selectedNodeId
                  ? `Loading defense graph for ${selectedNodeId}…`
                  : "Loading fleet defense topology…"}
              </Text>
            </div>
          ) : activeError ? (
            <div
              style={{
                height: "100%",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                padding: 24,
              }}
            >
              <Alert
                variant="light"
                color="red"
                icon={<WarningCircle size={16} />}
                role="alert"
                maw={460}
              >
                <Stack gap="sm">
                  <Text size="xs">{activeError}</Text>
                  <Group gap="xs">
                    <Button size="xs" variant="default" onClick={onRefresh}>
                      Retry
                    </Button>
                    {selectedNodeId && (
                      <Button
                        size="xs"
                        variant="subtle"
                        color="gray"
                        onClick={() => {
                          setInspected(null);
                          onSelectNode(null);
                        }}
                      >
                        Back to Hub
                      </Button>
                    )}
                  </Group>
                </Stack>
              </Alert>
            </div>
          ) : (
            <ReactFlow
              key={selectedNodeId ? `node-${selectedNodeId}-${filter}` : "hub"}
              nodes={rfNodes}
              edges={rfEdges}
              nodeTypes={nodeTypes}
              fitView
              fitViewOptions={{ padding: 0.16, maxZoom: 1.15 }}
              minZoom={0.45}
              maxZoom={1.4}
              nodesConnectable={false}
              nodesFocusable={false}
              edgesFocusable={false}
              onlyRenderVisibleElements
              proOptions={{ hideAttribution: true }}
              onNodeClick={handleNodeClick}
              onPaneClick={() => setInspected(null)}
            >
              <FitViewHelper trigger={`${selectedNodeId || "hub"}:${filter}:${rfNodes.length > 0 ? "ready" : "empty"}`} />
              <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="var(--vigil-dot)" />
              <Controls showInteractive={false} />
            </ReactFlow>
          )}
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
            <span style={{ width: 14, height: 2, background: palette.ok, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Closed</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: palette.blue, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Action</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: palette.teal, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Quarantine</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 0, borderTop: `2px dashed ${palette.crit}`, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Open Risk</Text>
          </Group>
          <Text size="xs" c="dimmed" ml="auto" className="mono">
            {isNodeLoading
              ? `Loading ${selectedNodeId}…`
              : selectedNodeId
              ? `${rfNodes.length} cards${quietSummaryCount > 0 ? ` · ${quietSummaryCount} quiet collapsed` : ""} · Click any card to inspect`
              : "Click any node to drill down into services"}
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
                ? "Click any service, outcome group, or summary card to isolate its path and view individual events."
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
                <Text size="xs" className="mono">{clip(inspected.data.pubkey_fp || "local", 24)}</Text>
              </div>
            </SimpleGrid>
          </Stack>
        ) : inspected.kind === "service" ? (
          <Stack gap="sm">
            <Group gap="xs">
              <ServiceIcon name={inspected.data.name} />
              <Text size="sm" fw={600} className="mono">{inspected.data.name}</Text>
              <Text size="xs" c="dimmed" className="mono">{inspected.data.kind}</Text>
              <Group gap={5} wrap="nowrap">
                <span
                  className="vigil-inline-dot"
                  style={{ background: inspected.data.healthy && inspected.data.active ? palette.ok : palette.warn }}
                />
                <Text size="xs" c="dimmed">{inspected.data.state}</Text>
              </Group>
              {inspected.data.exposed && (
                <Text size="xs" fw={500} style={{ color: palette.warn }}>Public</Text>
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
            {inspected.outcomes.length > 0 && (
              <Stack gap={6} pt="xs" style={{ borderTop: "1px solid var(--vigil-border)" }}>
                <Text size="xs" fw={500} c="dimmed">
                  Attached outcome groups ({inspected.outcomes.length})
                </Text>
                <Group gap={6} wrap="wrap">
                  {inspected.outcomes.map((g) => (
                    <Button
                      key={g.id}
                      variant="subtle"
                      color="gray"
                      size="xs"
                      leftSection={<OutcomeIcon icon={g.icon} color={palette[g.tone]} />}
                      onClick={() => setInspected({ kind: "outcome_group", group: g })}
                    >
                      {g.title}
                      {g.count > 1 && !g.title.includes(`(${g.count})`) ? ` ×${g.count}` : ""}
                    </Button>
                  ))}
                </Group>
              </Stack>
            )}
          </Stack>
        ) : inspected.kind === "quiet_summary" ? (
          <Stack gap="xs">
            <Group justify="space-between">
              <Text size="sm" fw={600}>
                Healthy quiet services ({inspected.services.length})
              </Text>
              <Text size="xs" c="dimmed">Active, local, no open risks or mitigations</Text>
            </Group>
            <Group gap={6} wrap="wrap" style={{ maxHeight: 160, overflowY: "auto" }}>
              {inspected.services.map((sv) => (
                <span key={sv.id || sv.name} className="vigil-count-chip mono">
                  {sv.name}
                </span>
              ))}
            </Group>
          </Stack>
        ) : inspected.group.items.length === 1 ? (
          // Single item in group -> clean direct inspector
          (() => {
            const single = inspected.group.items[0];
            if (single.kind === "mitigation") {
              const singleTitle =
                single.data.kind === "action"
                  ? formatActionSummary(single.data.action_type, single.data.target, single.data.summary)
                  : single.data.summary;
              return (
                <Group justify="space-between" wrap="wrap" gap="sm">
                  <Stack gap={4}>
                    <Group gap="xs">
                      <CheckCircle size={16} color={palette.ok} />
                      <Text size="sm" fw={600}>{singleTitle}</Text>
                      <Badge variant="light" color={sevColor(single.data.status)}>{single.data.status}</Badge>
                    </Group>
                    <Text size="xs" c="dimmed" className="mono num">
                      {single.data.kind} · action={single.data.action_type ? humanizeActionLabel(single.data.action_type) : "—"} · target={single.data.target || "—"} ·{" "}
                      {fmtAgo(single.data.timestamp)} ({fmtTimeShort(single.data.timestamp)} UTC)
                    </Text>
                  </Stack>
                  <Group gap="xs">
                    {single.data.incident_id && (
                      <Button variant="default" onClick={() => onOpenIncident(single.data.incident_id)}>
                        Open Incident
                      </Button>
                    )}
                    {isGraphMitigationUndoable(single.data) && (
                      <Button
                        variant="light"
                        color="red"
                        leftSection={<ArrowCounterClockwise size={13} />}
                        onClick={() => onUndoAction(String(single.data.id).replace(/^act:/, ""))}
                      >
                        Undo 24h
                      </Button>
                    )}
                  </Group>
                </Group>
              );
            }
            return (
              <Group justify="space-between" wrap="wrap" gap="sm">
                <Stack gap={4}>
                  <Group gap="xs">
                    <WarningCircle size={16} color={palette.crit} />
                    <Text size="sm" fw={600}>{single.data.title}</Text>
                    <Badge variant="light" color={sevColor(single.data.severity)}>
                      {single.data.severity}
                    </Badge>
                  </Group>
                  <Text size="xs" c="dimmed" className="mono num">
                    {single.data.kind} · target={single.data.target || "—"} · recommended=
                    {single.data.recommended_action ? humanizeActionLabel(single.data.recommended_action) : "manual"} ·{" "}
                    {fmtAgo(single.data.timestamp)}
                  </Text>
                </Stack>
                {single.data.incident_id && (
                  <Button variant="default" onClick={() => onOpenIncident(single.data.incident_id)}>
                    Open Incident
                  </Button>
                )}
              </Group>
            );
          })()
        ) : (
          // Aggregated group with multiple events -> clean scrollable clickable list
          <Stack gap="xs">
            <Group justify="space-between" wrap="wrap">
              <Group gap="xs">
                <OutcomeIcon icon={inspected.group.icon} color={palette[inspected.group.tone]} />
                <Text size="sm" fw={600}>{inspected.group.title}</Text>
                <span className="vigil-count-chip">{inspected.group.count} events</span>
                {inspected.group.subtitle && (
                  <Text size="xs" c="dimmed" className="mono">{inspected.group.subtitle}</Text>
                )}
              </Group>
              <Text size="xs" c="dimmed" className="mono num">
                Latest {fmtAgo(inspected.group.latestTimestamp)}
              </Text>
            </Group>
            <Stack gap={4} style={{ maxHeight: 220, overflowY: "auto" }}>
              {inspected.group.items.slice(0, 60).map((item) => (
                <Group
                  key={item.id}
                  justify="space-between"
                  wrap="nowrap"
                  py={4}
                  px={6}
                  style={{ borderBottom: "1px solid var(--vigil-border-subtle)" }}
                >
                  <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
                    <OutcomeIcon icon={item.cls.icon} color={palette[item.cls.tone]} />
                    <div style={{ minWidth: 0 }}>
                      <Text size="xs" fw={500} truncate>
                        {item.data.kind === "action"
                          ? formatActionSummary(item.data.action_type, item.data.target, item.data.summary)
                          : item.data.title || item.data.summary || item.cls.shortTitle}
                      </Text>
                      <Text size="xs" c="dimmed" className="mono" truncate>
                        {item.data.target || (item.data.action_type ? humanizeActionLabel(item.data.action_type) : "") || item.data.kind || "event"}
                        {item.data.severity ? ` · ${item.data.severity}` : ""}
                        {item.data.status ? ` · ${item.data.status}` : ""}
                      </Text>
                    </div>
                  </Group>
                  <Group gap="xs" wrap="nowrap" style={{ flexShrink: 0 }}>
                    <Text size="xs" c="dimmed" className="mono num">
                      {fmtAgo(item.data.timestamp)}
                    </Text>
                    {item.data.incident_id && (
                      <Button
                        variant="subtle"
                        color="gray"
                        size="xs"
                        onClick={() => onOpenIncident(item.data.incident_id)}
                      >
                        Open
                      </Button>
                    )}
                    {item.kind === "mitigation" && isGraphMitigationUndoable(item.data) && (
                      <Button
                        variant="subtle"
                        color="red"
                        size="xs"
                        onClick={() => onUndoAction(String(item.data.id).replace(/^act:/, ""))}
                      >
                        Undo
                      </Button>
                    )}
                  </Group>
                </Group>
              ))}
              {inspected.group.items.length > 60 && (
                <Text size="xs" c="dimmed" ta="center" py={4}>
                  Showing latest 60 of {inspected.group.items.length} events.
                </Text>
              )}
            </Stack>
          </Stack>
        )}
      </Paper>
    </Stack>
  );
}

export default GraphView;
